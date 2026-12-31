"""``accept-gap``: the operator's way out of a window gap that can never clear by itself."""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import replace

import pytest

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
    return cli.main(
        ["--config", str(tmp_path / "config.yml"), "accept-gap", "--", source_id], env={}, clock=lambda: now
    )


def test_accepting_a_gap_lets_the_source_continue_from_its_current_window(tmp_path):
    cfg = config(tmp_path)
    notifier = Notifier()
    assert _pass(cfg, [_window("1001")], notifier, NOW) == 0
    assert _pass(cfg, [_window("1002")], notifier, NOW + 60) == 1
    assert "advisory-radar accept-gap -- s1" in _state(cfg)["source_health"]["s1"]["error"]
    assert len(notifier.sent) == 1
    stored = _state(cfg)
    stored["feeds"] = {"s1": {"etag": "old"}, "s2": {"etag": "kept"}}
    cfg.store().save(stored)

    assert _cli(tmp_path, "s1") == 0
    accepted = _state(cfg)
    assert accepted["feeds"] == {"s2": {"etag": "kept"}}, "a 304 against the old validators would hide the window"
    assert "s1" not in accepted["windows"]
    assert accepted["accepted_gaps"] == {"s1": NOW + 120}
    assert accepted["source_health"]["s1"]["error"] == "the window gap was accepted; the next pass reads the source"

    assert _pass(cfg, [_window("1002")], notifier, NOW + 180) == 0
    assert len(notifier.sent) == 2, "the unseen entry of the current window is classified"
    assert _state(cfg)["windows"]["s1"] == ["s1:1002"]
    assert _state(cfg)["accepted_gaps"] == {"s1": NOW + 120}


@pytest.mark.parametrize("source_id", ["-vendor", "-h", "--help"])
def test_the_command_a_gap_names_works_for_an_id_that_looks_like_an_option(tmp_path, source_id):
    config(tmp_path)
    path = tmp_path / "config.yml"
    path.write_text(path.read_text().replace("id: s1", f'id: "{source_id}"'))
    cfg = cli.load_config(path, {})
    for turn, guid in enumerate(("1001", "1002")):
        window = WindowSource(source_id, [item(guid, f"Advisory CVE-2099-{guid}")], truncated=True)
        _pass(cfg, [window], Notifier(), NOW + turn)
    command = re.search(r"advisory-radar (accept-gap .*)", _state(cfg)["source_health"][source_id]["error"])
    assert command is not None
    argv = ["--config", str(path), *shlex.split(command[1])]
    assert cli.main(argv, env={}, clock=lambda: NOW + 60) == 0
    assert source_id not in _state(cfg)["windows"]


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


GAP_BODY = "sources:\n  - id: s1\n    type: rss\n    url: https://feeds.example.com/a\nnotifiers: []\n"


class OutageSource(WindowSource):
    """Its server answers with an error."""

    def __init__(self):
        super().__init__("s1", [])

    def fetch(self, http, state):
        raise core.SourceError("HTTP 503")


class CutSource(WindowSource):
    """The pass budget runs out during its fetch."""

    def __init__(self, spend):
        super().__init__("s1", [])
        self.spend = spend

    def fetch(self, http, state):
        self.spend()
        return http("GET", "https://feeds.example.com/a", {}, None)


def _outage(cfg, how: str, now: int) -> int:
    """The exit code of one pass whose fetch of ``s1`` fails for a reason that is not a gap."""
    ticks = [0.0]

    def spend():
        ticks[0] += 10_000

    source = OutageSource() if how == "failed" else CutSource(spend)
    code = pipeline.run_pass(
        replace(cfg, pass_budget_seconds=60) if how == "cut" else cfg,
        [source],
        [Notifier()],
        http=http_for({}),
        clock=lambda: float(now),
        sleep=lambda s: None,
        monotonic=lambda: ticks[0],
    )
    error = _state(cfg)["source_health"]["s1"]["error"]
    assert (pipeline.BUDGET_CUT_ERROR if how == "cut" else "HTTP 503") in error
    return code


def test_every_pass_fails_until_the_gap_ends_even_when_it_does_not_read_the_source(tmp_path):
    cfg = config(tmp_path)
    _pass(cfg, [_window("1001")], Notifier(), NOW)
    assert _outage(cfg, "cut", NOW + 30) == 0, "a pass that the budget cut is incomplete and not failed"
    assert _pass(cfg, [_window("1002")], Notifier(), NOW + 60) == 1
    assert _outage(cfg, "cut", NOW + 120) == 1
    throttled = replace(cfg, source_intervals={"s1": 86400})
    assert _pass(throttled, [_window("1002")], Notifier(), NOW + 180) == 1
    assert _pass(cfg, [], Notifier(), NOW + 240) == 0, "a disabled source fails nothing"
    assert _cli(tmp_path, "s1", NOW + 300) == 0
    assert _outage(cfg, "cut", NOW + 360) == 0


@pytest.mark.parametrize("previous_release", [False, True])
@pytest.mark.parametrize("how", ["failed", "cut"])
def test_a_gap_can_be_accepted_during_a_later_outage(tmp_path, how, previous_release):
    cfg = config(tmp_path)
    _pass(cfg, [_window("1001")], Notifier(), NOW)
    assert _pass(cfg, [_window("1002")], Notifier(), NOW + 60) == 1
    if previous_release:  # it recorded a gap in the health error only
        state = _state(cfg)
        state.pop("window_gaps", None)
        cfg.store().save(state)
    _outage(cfg, how, NOW + 120)
    _outage(cfg, how, NOW + 180)

    assert _cli(tmp_path, "s1", NOW + 240) == 0
    assert "s1" not in _state(cfg)["windows"]
    assert _cli(tmp_path, "s1", NOW + 240) == 1, "the gap is accepted once"
    _outage(cfg, how, NOW + 300)
    assert _cli(tmp_path, "s1", NOW + 360) == 1, "an outage after the action is not a gap"
    assert _pass(cfg, [_window("1002")], Notifier(), NOW + 420) == 0
    _outage(cfg, how, NOW + 480)
    assert _cli(tmp_path, "s1", NOW + 540) == 1


def test_a_refused_window_leaves_no_validators_for_a_source_that_still_carries_work(tmp_path):
    """Its commit runs for the candidates of an earlier pass and must not write what the refused fetch staged."""

    class StagingSource(WindowSource):
        staged = None

        def fetch(self, http, state):
            self.staged = {"etag": self._items[0].guid}
            return super().fetch(http, state)

        def commit(self, state):
            if self.staged is not None:
                state.setdefault("feeds", {})["s1"] = self.staged
                self.staged = None

    cfg = config(tmp_path)
    _pass(cfg, [StagingSource("s1", [item("1001", "Advisory CVE-2099-1001")], truncated=True)], Notifier(), NOW)
    before = _state(cfg)
    before["carry"] = {"s1": [core.item_to_state(item("1500", "Advisory CVE-2099-1500"))]}
    cfg.store().save(before)
    refused = StagingSource("s1", [item("2001", "Advisory CVE-2099-2001")], truncated=True)
    assert _pass(cfg, [refused], Notifier(), NOW + 60) == 1
    assert "src:1500" in _state(cfg)["seen"], "the carried candidate was classified"
    assert _state(cfg)["feeds"] == before["feeds"]


def test_a_window_that_overlaps_again_ends_the_gap(tmp_path):
    cfg = config(tmp_path)
    _pass(cfg, [_window("1001")], Notifier(), NOW)
    assert _pass(cfg, [_window("1002")], Notifier(), NOW + 60) == 1
    _outage(cfg, "failed", NOW + 120)
    assert _pass(cfg, [_window("1001", "1002")], Notifier(), NOW + 180) == 0
    _outage(cfg, "failed", NOW + 240)
    assert not pipeline.in_window_gap(_state(cfg), "s1")
    assert _cli(tmp_path, "s1", NOW + 300) == 1


def test_a_short_window_that_shares_nothing_does_not_end_a_gap(tmp_path):
    cfg = config(tmp_path)
    _pass(cfg, [_window("1001")], Notifier(), NOW)
    assert _pass(cfg, [_window("1002")], Notifier(), NOW + 60) == 1
    for turn, guids in enumerate((["1003"], [])):
        short = WindowSource("s1", [item(guid, f"Advisory CVE-2099-{guid}") for guid in guids])
        assert _pass(cfg, [short], Notifier(), NOW + 120 + turn) == 1
        assert _state(cfg)["windows"]["s1"] == ["s1:1001"]
        assert pipeline.in_window_gap(_state(cfg), "s1")
    overlap = WindowSource("s1", [item("1001", "Advisory CVE-2099-1001")])
    assert _pass(cfg, [overlap], Notifier(), NOW + 180) == 0
    assert not pipeline.in_window_gap(_state(cfg), "s1")


def test_removing_a_source_ends_its_gap_and_disabling_it_does_not(tmp_path):
    cfg = config(tmp_path)
    _pass(cfg, [_window("1001")], Notifier(), NOW)
    assert _pass(cfg, [_window("1002")], Notifier(), NOW + 60) == 1
    _pass(cfg, [], Notifier(), NOW + 120)  # still declared, so only disabled
    assert pipeline.in_window_gap(_state(cfg), "s1")

    path = tmp_path / "config.yml"
    path.write_text(path.read_text().replace("  - id: s1\n    type: rss\n    url: https://feeds.example.com/a\n", ""))
    _pass(cli.load_config(path, {}), [], Notifier(), NOW + 180)
    assert not pipeline.in_window_gap(_state(cfg), "s1")
    assert "s1" not in _state(cfg)["window_gaps"]


def test_sources_page_accepts_a_gap_during_an_outage(tmp_path):
    cfg = config(tmp_path)
    _pass(cfg, [_window("1001")], Notifier(), NOW)
    assert _pass(cfg, [_window("1002")], Notifier(), NOW + 60) == 1
    _outage(cfg, "failed", NOW + 120)
    client, _, runtime = make_client(tmp_path, body=GAP_BODY, state=_state(cfg))
    form = {"csrf": sign_in(client), "id": "s1"}

    listed = client.get("/sources").text
    assert "HTTP 503" in listed
    assert "still in a window gap" in listed
    assert "action='/sources/accept-gap'" in listed
    assert client.post("/sources/accept-gap", data=form).status_code == 200
    assert client.post("/sources/accept-gap/confirm", data=form, follow_redirects=False).status_code == 303
    assert "s1" not in runtime.cfg.store().load()["windows"]
    assert client.post("/sources/accept-gap/confirm", data=form).status_code == 409
