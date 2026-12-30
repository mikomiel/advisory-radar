"""``accept-gap``: the operator's way out of a window gap that can never clear by itself."""

from __future__ import annotations

import json

from advisory_radar import cli, core, pipeline
from advisory_radar.sources import RssSource
from advisory_radar.state import state_lock
from test_regressions import NOW, Notifier, WindowSource, config, http_for, item
from test_ui import make_client, sign_in


def _pass(cfg, sources, notifier, now: int, http=None) -> int:
    return pipeline.run_pass(
        cfg, sources, [notifier], http=http or http_for({}), clock=lambda: float(now), sleep=lambda s: None
    )


def _window(*guids: str) -> WindowSource:
    return WindowSource("s1", [item(guid, f"Advisory CVE-2099-{guid}") for guid in guids], truncated=True)


def _state(cfg) -> dict:
    return json.loads(cfg.state_path.read_text())


def _cli(tmp_path, source_id: str, now: int = NOW + 120) -> int:
    return cli.main(["--config", str(tmp_path / "config.yml"), "accept-gap", source_id], env={}, clock=lambda: now)


def test_accepting_a_gap_lets_the_source_continue_from_its_current_window(tmp_path):
    cfg = config(tmp_path)
    notifier = Notifier()
    assert _pass(cfg, [_window("1001")], notifier, NOW) == 0
    assert _pass(cfg, [_window("1002")], notifier, NOW + 60) == 1
    assert "advisory-radar accept-gap s1" in _state(cfg)["source_health"]["s1"]["error"]
    assert len(notifier.sent) == 1
    stored = _state(cfg)
    stored["feeds"] = {"s1": {"etag": "old"}, "s2": {"etag": "kept"}}
    cfg.store().save(stored)

    assert _cli(tmp_path, "s1") == 0
    accepted = _state(cfg)
    assert accepted["feeds"] == {"s2": {"etag": "kept"}}, "a 304 against the old validators would hide the window"
    assert "s1" not in accepted["windows"]
    assert accepted["accepted_gaps"] == {"s1": NOW + 120}

    assert _pass(cfg, [_window("1002")], notifier, NOW + 180) == 0
    assert len(notifier.sent) == 2, "the unseen entry of the current window is classified"
    assert _state(cfg)["windows"]["s1"] == ["s1:1002"]
    assert _state(cfg)["accepted_gaps"] == {"s1": NOW + 120}


def test_accept_gap_refuses_an_unknown_source_and_one_without_a_gap(tmp_path, caplog):
    cfg = config(tmp_path)
    assert _pass(cfg, [_window("1001")], Notifier(), NOW) == 0
    before = cfg.state_path.read_bytes()

    assert _cli(tmp_path, "nope") == 1
    assert "no configured source has id 'nope'" in caplog.text
    assert _cli(tmp_path, "s1") == 1
    assert "is not in a window gap" in caplog.text
    assert cfg.state_path.read_bytes() == before


def test_a_long_paginated_feed_stays_readable_after_its_gap_is_accepted(tmp_path):
    cfg = config(tmp_path)
    base = "https://feeds.example.com/a"

    def page(number: int, prefix: str) -> bytes:
        return json.dumps(
            {
                "version": "https://jsonfeed.org/version/1.1",
                "items": [{"id": f"{prefix}-{number}", "title": "note", "content_text": "notes"}],
                "next_url": f"{base}?page={number + 1}",
            }
        ).encode()

    def http(prefix: str):
        pages = {base: page(1, prefix)}
        pages.update({f"{base}?page={n}": page(n, prefix) for n in range(2, 40)})
        return http_for(pages)

    source = RssSource("s1", base, follow_next_url=True)
    state = core.new_state()
    state["windows"] = {"s1": ["s1:gone"]}
    state["seeded"] = {"s1": True}
    cfg.store().save(state)
    assert _pass(cfg, [source], Notifier(), NOW, http("new")) == 1
    assert pipeline.in_window_gap(_state(cfg), "s1")

    assert _cli(tmp_path, "s1") == 0
    _pass(cfg, [source], Notifier(), NOW + 60, http("new"))  # still says the walk was cut short, once
    assert _pass(cfg, [source], Notifier(), NOW + 120, http("new")) == 0


def test_a_removed_source_loses_its_window_and_comes_back_without_its_backlog(tmp_path):
    cfg = config(tmp_path)
    notifier = Notifier()
    assert _pass(cfg, [_window("1001")], notifier, NOW) == 0
    state = _state(cfg)
    state["accepted_gaps"] = {"s1": NOW}
    cfg.store().save(state)
    path = tmp_path / "config.yml"
    declared = path.read_text()
    path.write_text(declared.replace("  - id: s1\n    type: rss\n    url: https://feeds.example.com/a\n", ""))
    removed = cli.load_config(path, {})

    assert _pass(removed, [], notifier, NOW + 60) == 0
    assert "s1" not in _state(cfg)["windows"]
    assert _state(cfg)["accepted_gaps"] == {}

    path.write_text(declared)
    later = NOW + 30 * 86400
    old = [core.Item(f"old-{n}", f"Advisory CVE-2099-200{n}", "", "notes", NOW + 120, ()) for n in range(3)]
    assert _pass(cfg, [WindowSource("s1", old, truncated=True)], notifier, later) == 0
    assert len(notifier.sent) == 1, "nothing older than the backlog age is sent"


def test_sources_page_accepts_a_gap_after_a_confirmation(tmp_path):
    state = core.new_state()
    state["windows"] = {"s1": ["s1:gone"]}
    state["source_health"] = {"s1": {"at": NOW, "ok": False, "error": f"{pipeline.GAP_ERROR_PREFIX} full"}}
    body = "sources:\n  - id: s1\n    type: rss\n    url: https://feeds.example.com/a\nnotifiers: []\n"
    client, _, runtime = make_client(tmp_path, body=body, state=state)
    csrf = sign_in(client)
    form = {"csrf": csrf, "id": "s1"}

    assert "action='/sources/accept-gap'" in client.get("/sources").text
    assert client.post("/sources/accept-gap", data={"id": "s1"}).status_code == 403
    preview = client.post("/sources/accept-gap", data=form)
    assert "action='/sources/accept-gap/confirm'" in preview.text
    assert "s1" in runtime.cfg.store().load()["windows"], "the preview changes nothing"

    with state_lock(runtime.cfg.state_path):
        assert client.post("/sources/accept-gap/confirm", data=form).status_code == 409
    unknown = client.post("/sources/accept-gap/confirm", data={"csrf": csrf, "id": "nope"})
    assert unknown.status_code == 404
    assert client.post("/sources/accept-gap/confirm", data=form, follow_redirects=False).status_code == 303

    assert "s1" not in runtime.cfg.store().load()["windows"]
    listed = client.get("/sources").text
    assert "gap accepted" in listed
    assert "action='/sources/accept-gap'" not in listed
    assert client.post("/sources/accept-gap/confirm", data=form).status_code == 409
