"""A source with nothing new leaves its share of the delivery cap to the sources that have news."""

from __future__ import annotations

from dataclasses import replace

import pytest

from advisory_radar import core, pipeline
from advisory_radar.state import save_state
from test_pipeline import (
    NOW,
    FakeNotifier,
    WindowSource,
    fake_http,
    make_config,
    make_policy,
    queued_message,
)


def entry(source_id: str, number: int) -> core.Item:
    """One recent entry; its CVE is in the KEV catalogue of ``run``, so its message is critical."""
    cve = f"CVE-2099-{number}"
    return core.Item(f"g{number}", f"Advisory {cve}", f"https://{source_id}.example.com/{number}", "", NOW - 60, (cve,))


def run(tmp_path, monkeypatch, windows: dict[str, list[core.Item]], **stored) -> dict[str, int]:
    """One pass over seeded sources with a channel that is down; returns the new messages per source."""
    make_policy(tmp_path)
    cfg = replace(make_config(tmp_path), declared_source_ids=frozenset(windows))
    state = core.new_state()
    state.update({"seeded": dict.fromkeys(windows, True), **stored})
    save_state(cfg.state_path, state)
    listed = frozenset(cve for items in windows.values() for item in items for cve in item.explicit)
    monkeypatch.setattr(pipeline, "load_kev", lambda *args, **kwargs: (listed, True))
    pipeline.run_pass(
        cfg,
        [WindowSource(source_id, items) for source_id, items in windows.items()],
        [FakeNotifier(500)],
        http=fake_http,
        clock=lambda: float(NOW),
        sleep=lambda seconds: None,
    )
    pending = cfg.store().load()["pending"]
    assert len(pending) <= core.DELIVERY_CAP, "the cap still bounds the pass"
    return {source_id: sum(row["source_id"] == source_id for row in pending) for source_id in windows}


def known(*items: core.Item) -> dict:
    """The ``seen`` records of entries an earlier pass delivered."""
    return {cve: {"at": NOW - 3600, "outcome": "delivered"} for item in items for cve in item.explicit}


def test_one_busy_source_gets_the_share_of_the_quiet_ones(tmp_path, monkeypatch):
    old = [entry("quiet", number) for number in range(2000, 2010)]
    unnamed = core.Item("plain", "An entry without an id", "https://quiet.example.com/plain", "", NOW - 60, ())
    windows = {"quiet": [*old, unnamed], "busy": [entry("busy", number) for number in range(1000, 1004)], "empty": []}
    seen = {**known(*old), "src:quiet:plain": {"at": NOW - 3600, "outcome": "delivered"}}
    assert run(tmp_path, monkeypatch, windows, seen=seen) == {"quiet": 0, "busy": 4, "empty": 0}


def test_an_entry_a_queued_message_owns_or_the_scope_leaves_out_is_no_work(tmp_path, monkeypatch):
    owned = entry("owned", 2000)
    # nginx.org news without a security keyword is out of scope (``core.filter_reason``).
    release = core.Item("rel", "nginx-9.9.9 mainline version has been released", "https://nginx.org/", "", NOW - 60, ())
    windows = {"owned": [owned], "scope": [release], "busy": [entry("busy", number) for number in range(1000, 1004)]}
    counts = run(tmp_path, monkeypatch, windows, pending=[queued_message("CVE-2099-2000", "critical")])
    assert counts == {"owned": 0, "scope": 0, "busy": 4}


def test_sources_that_all_have_news_each_get_a_message(tmp_path, monkeypatch):
    windows = {
        source_id: [entry(source_id, start + number) for number in range(core.DELIVERY_CAP + 2)]
        for source_id, start in (("a", 1000), ("b", 2000), ("c", 3000))
    }
    assert min(run(tmp_path, monkeypatch, windows).values()) >= 1


@pytest.mark.parametrize("carried", [False, True], ids=["in-the-window", "carried"])
def test_a_busy_source_leaves_room_for_the_other_one_with_news(tmp_path, monkeypatch, carried):
    """Three messages wait already, so two places are free: a share of the whole cap would give both to one source."""
    item = entry("other", 2000)
    windows = {"busy": [entry("busy", number) for number in range(1000, 1007)], "other": [item], "empty": []}
    stored = {"pending": [queued_message(f"CVE-2099-{number}", "critical") for number in range(3000, 3003)]}
    if carried:
        windows["other"] = []
        stored["carry"] = {"other": [core.item_to_state(item)]}
    assert run(tmp_path, monkeypatch, windows, **stored) == {"busy": 1, "other": 1, "empty": 0}


def test_a_cve_of_two_sources_goes_to_the_one_that_reaches_it_first_with_equal_shares(tmp_path, monkeypatch):
    """``first`` must not use the free room to take the CVE before ``second`` had its turn."""
    windows = {
        "first": [entry("first", number) for number in (1000, 1002)],
        "second": [entry("second", 1002)],
        "empty": [],
    }
    assert run(tmp_path, monkeypatch, windows) == {"first": 1, "second": 1, "empty": 0}


def test_a_later_turn_starts_with_the_source_that_the_next_pass_would_start_with(tmp_path, monkeypatch):
    windows = {
        "first": [entry("first", number) for number in (1000, 1002)],
        "second": [entry("second", number) for number in (1001, 1002)],
        "empty": [],
    }
    assert run(tmp_path, monkeypatch, windows) == {"first": 1, "second": 2, "empty": 0}
