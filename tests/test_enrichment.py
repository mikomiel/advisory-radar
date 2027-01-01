"""Capped CVEs: the remaining enrichment work is durable, fair across sources and drained inside the pass budget.

An advisory that names more CVEs than one item may look up (``core.MAX_ITEM_CVE_LOOKUPS``) leaves the rest watched for
KEV only. These tests run whole passes against the fake network of ``test_pass_budget``, with one fake clock for the
wall clock, the pass budget and ``sleep``. Every pass loads the state document from disk, so each one is also a restart.
"""

from __future__ import annotations

import email.utils
import json
import time
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from advisory_radar import adobe, cli, core, enrichment, pipeline, watchlist
from advisory_radar.config import DEFAULT_THRESHOLDS, load_config
from advisory_radar.sources import KevSource
from advisory_radar.state import save_state
from advisory_radar.web import create_app
from test_pass_budget import NOW, Clock, Net, config, prepare, run, signed_in, stored
from test_web import make_app_client

DAY = 86400


def rss(*entries: tuple[str, list[str], int]) -> bytes:
    """An RSS document with one entry per ``(guid, CVE ids it names, hours old)``."""
    items = "".join(
        f"<item><title>Vendor advisory {guid}</title><link>https://vendor.example.com/{guid}</link>"
        f"<guid>{guid}</guid><description>Fixes {', '.join(cves)}.</description>"
        f"<pubDate>{email.utils.formatdate(NOW - hours * 3600, usegmt=True)}</pubDate></item>"
        for guid, cves, hours in entries
    )
    return (
        '<?xml version="1.0"?><rss version="2.0"><channel><title>T</title><link>https://feeds.example.com/</link>'
        f"{items}</channel></rss>"
    ).encode()


def advisory(guid: str, cves: list[str], hours: int = 3) -> bytes:
    return rss((guid, cves, hours))


class Scored(Net):
    """The fake internet with chosen answers: ``critical`` CVEs are remote and unauthenticated, ``down`` ones fail."""

    def __init__(self, clock: Clock) -> None:
        super().__init__(clock)
        self.critical: set[str] = set()
        self.down: set[str] = set()

    def __call__(self, method, url, headers, body):
        if not url.startswith(core.CVE_ORG_URL):
            return super().__call__(method, url, headers, body)
        cve = url.rsplit("/", 1)[1]
        status, headers_, payload = super().__call__(method, url, headers, body)
        if cve in self.down:
            return 500, {}, b""
        if cve in self.critical and status == 200:
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            record = {
                "cveMetadata": {"cveId": cve, "state": "PUBLISHED"},
                "containers": {"cna": {"metrics": [{"cvssV3_1": {"baseScore": 9.8, "vectorString": vector}}]}},
            }
            return 200, {}, json.dumps(record).encode()
        return status, headers_, payload


class Bare(Scored):
    """``Scored`` whose CVE.org, once ``bare`` is set, knows every CVE but scores none, so each lookup falls to NVD."""

    bare = False

    def __call__(self, method, url, headers, body):
        status, headers_, payload = super().__call__(method, url, headers, body)
        if self.bare and url.startswith(core.CVE_ORG_URL) and status == 200:
            record = {"cveMetadata": {"cveId": url.rsplit("/", 1)[1], "state": "PUBLISHED"}, "containers": {"cna": {}}}
            return 200, {}, json.dumps(record).encode()
        return status, headers_, payload


class LowInNvd(Bare):
    """``Bare`` whose NVD scores the CVEs in ``low`` 2.0: only a CVE that gets its NVD request is known to be low."""

    bare = True

    def __init__(self, clock: Clock) -> None:
        super().__init__(clock)
        self.low: set[str] = set()
        self.active: set[str] = set()

    def __call__(self, method, url, headers, body):
        status, headers_, payload = super().__call__(method, url, headers, body)
        cve = url.rsplit("=", 1)[-1]
        if url.startswith(core.NVD_URL) and cve in self.low:
            data = {"version": "3.1", "baseScore": 2.0, "vectorString": "CVSS:3.1/AV:L"}
            metrics = {"cvssMetricV31": [{"type": "Primary", "cvssData": data}]}
            return 200, {}, json.dumps({"vulnerabilities": [{"cve": {"id": cve, "metrics": metrics}}]}).encode()
        if url.startswith(core.CVE_ORG_URL) and url.rsplit("/", 1)[1] in self.active:
            other = {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}]}}
            adp = {"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [{"other": other}]}
            identity = {"cveId": url.rsplit("/", 1)[1], "state": "PUBLISHED"}
            return 200, {}, json.dumps({"cveMetadata": identity, "containers": {"cna": {}, "adp": [adp]}}).encode()
        return status, headers_, payload


def looked_up(net: Net, start: int = 0) -> list[str]:
    """The CVEs asked of CVE.org since call number ``start``, in order."""
    return [url.rsplit("/", 1)[1] for url in net.calls[start:] if url.startswith(core.CVE_ORG_URL)]


def capped(state: dict, source: str | None = None) -> set[str]:
    """The watched CVEs that were never measured, of one source or of all."""
    return {
        cve
        for cve, entry in state["watch"].items()
        if entry["kev_only"] and (source is None or entry["source_id"] == source)
    }


def delivered_advisories(tmp_path: Path, big: int = 35, small: int = 12, net_class: type[Scored] = Scored):
    """Pass one: source ``a`` delivers one advisory naming ``big`` CVEs and source ``b`` one naming ``small``."""
    prepare(tmp_path)
    clock = Clock()
    net = net_class(clock)
    net.feeds["https://a.example.com/feed"] = advisory("big", [f"CVE-2026-{3000 + n}" for n in range(big)])
    net.feeds["https://b.example.com/feed"] = advisory("small", [f"CVE-2026-{4000 + n}" for n in range(small)])
    cfg = config(tmp_path, ids=("a", "b"))
    assert run(cfg, net, clock) == 0
    return cfg, net, clock


def test_a_large_advisory_is_measured_in_full_without_starving_another_source(tmp_path):
    cfg, net, clock = delivered_advisories(tmp_path)
    state = stored(tmp_path)
    assert (len(capped(state, "a")), len(capped(state, "b"))) == (25, 2), "each advisory is measured up to the item cap"
    target = sorted(capped(state, "a"))[7]
    net.critical.add(target)
    sent = len(net.posts)
    assert run(cfg, net, clock) == 0
    state = stored(tmp_path)
    assert capped(state, "b") == set(), "the small advisory is not queued behind the large one"
    assert len(capped(state, "a")) == 25 - (enrichment.PER_PASS - 2), "the rest of the pass went to the large one"
    escalations = [post for post in net.posts[sent:] if post["kind"] == "escalation"]
    assert [(post["ids"], post["tag"]) for post in escalations] == [([target], "critical")]
    for left in (7, 0):
        assert run(cfg, net, clock) == 0
        assert len(capped(stored(tmp_path))) == left
    state = stored(tmp_path)
    assert all(entry["kev_only"] is False and "enrich" not in entry for entry in state["watch"].values())
    assert len(state["watch"]) == 47 and set(state["watch"]) <= set(state["cache"]), "every CVE has complete facts"
    assert "enrich_cursor" not in state, "nothing is left to rotate over"
    assert enrichment.coverage(state["watch"], NOW) == enrichment.Coverage(47, 0, 0, 0, None)


def test_the_drain_looks_up_no_more_than_its_cap_in_one_pass(tmp_path):
    cfg, net, clock = delivered_advisories(tmp_path)
    before = capped(stored(tmp_path))
    start = len(net.calls)
    assert run(cfg, net, clock) == 0
    asked = looked_up(net, start)
    assert len(asked) == enrichment.PER_PASS and set(asked) <= before and len(set(asked)) == len(asked)


def test_the_drain_cannot_spend_the_nvd_allowance_the_new_items_share(tmp_path):
    cfg, net, clock = delivered_advisories(tmp_path, net_class=Bare)
    net.bare = True  # from here on every CVE needs NVD for its score
    net.feeds["https://b.example.com/feed"] = advisory("fresh", ["CVE-2026-5001"], hours=1)
    before = capped(stored(tmp_path))
    start = len(net.calls)
    assert run(cfg, net, clock) == 0
    asked = [url for url in net.calls[start:] if url.startswith(core.NVD_URL)]
    assert len(asked) == enrichment.NVD_PER_PASS + 1, "the drain stops at its share and the new item still asks"
    state = stored(tmp_path)
    assert "CVE-2026-5001" in state["cache"], "the new item was measured in full"
    assert len(before - capped(state)) == enrichment.NVD_PER_PASS
    waiting = {cve for cve in capped(state) if enrichment.outstanding(state["watch"][cve]) == enrichment.DEFERRED}
    assert len(waiting) == enrichment.PER_PASS - enrichment.NVD_PER_PASS, "the rest wait, and are not counted as tried"
    assert all(state["watch"][cve]["enrich"]["tries"] == 0 for cve in waiting)
    assert {"outcome", "deferred"}.isdisjoint(state["runs"][-1]), "the allowance is no time budget: not incomplete"


def test_a_new_item_is_still_classified_in_a_pass_that_drains_a_large_advisory(tmp_path):
    cfg, net, clock = delivered_advisories(tmp_path)
    net.feeds["https://b.example.com/feed"] = advisory("fresh", ["CVE-2026-5001"], hours=1)
    sent = len(net.posts)
    assert run(cfg, net, clock) == 0
    assert [post["ids"] for post in net.posts[sent:]] == [["CVE-2026-5001"]], "the new item is sent in that pass"
    assert len(capped(stored(tmp_path))) == 27 - enrichment.PER_PASS


def test_the_drain_is_held_to_the_refresh_share_of_the_pass_budget_and_keeps_what_it_did_not_reach(tmp_path):
    cfg, net, clock = delivered_advisories(tmp_path)
    before = capped(stored(tmp_path))
    net.cost["cveawg.mitre.org"] = 30  # the refresh share of the default budget is 120 s
    net.feeds["https://b.example.com/feed"] = advisory("fresh", ["CVE-2026-5001"], hours=1)
    sent, start, began = len(net.posts), len(net.calls), clock.now
    assert run(cfg, net, clock) == 0
    asked = [cve for cve in looked_up(net, start) if cve in before]
    assert len(asked) == 4, "four lookups of 30 s fill the refresh share, and the other six are not started"
    assert [post["ids"] for post in net.posts[sent:]] == [["CVE-2026-5001"]], "new-item work keeps its own share"
    assert clock.now - began <= 600
    state = stored(tmp_path)
    deferred = {cve for cve in capped(state) if enrichment.outstanding(state["watch"][cve]) == enrichment.DEFERRED}
    assert len(deferred) == 6 and not deferred & set(asked)
    assert {"outcome", "deferred"}.isdisjoint(state["runs"][-1]), "outstanding enrichment is not an incomplete pass"
    coverage = enrichment.coverage(state["watch"], int(clock.now))
    assert (coverage.deferred, coverage.failed) == (6, 0), "the budget is not a failure of the provider"
    net.cost.clear()
    start = len(net.calls)
    assert run(cfg, net, clock) == 0
    again = looked_up(net, start)
    assert set(again[:6]) == deferred, "what the budget deferred is looked up first next time"


def test_a_lookup_the_budget_cut_takes_its_turn_and_cannot_starve_the_other_sources(tmp_path):
    """One CVE whose lookup outlasts the refresh share must not be picked first for ever.

    Its request spends the whole share on every pass, so nothing behind it can start. A lookup that began and was cut
    has had its turn: the next pass starts after its source and tries it last inside that source.
    """
    cfg, net, clock = delivered_advisories(tmp_path, big=13, small=11)
    state = stored(tmp_path)
    slow = min(capped(state, "a"))  # the one the drain picks first
    assert len(capped(state)) == 4 and slow in capped(state, "a")
    net.cost[f"{core.CVE_ORG_URL}{slow}"] = 500  # longer than the whole refresh share
    for _ in range(2):
        assert run(cfg, net, clock) == 0
    state = stored(tmp_path)
    assert capped(state) == {slow}, "every other waiting CVE, of both sources, was measured within two passes"
    marker = state["watch"][slow]["enrich"]
    assert (marker["state"], marker["tries"]) == (enrichment.DEFERRED, 0), "a cut lookup is no failure of a provider"
    start = len(net.calls)
    assert run(cfg, net, clock) == 0
    assert looked_up(net, start) == [slow], "it is asked again on the next pass, not after a day as a failed one is"
    assert enrichment.coverage(stored(tmp_path)["watch"], int(clock.now)).failed == 0


def test_a_daily_re_score_the_budget_cut_does_not_hold_the_drain_back_either(tmp_path):
    """The re-scores go first in the same stage, so one whose lookup never finishes would starve the drain as well."""
    due, waiting = "CVE-2026-6001", "CVE-2026-6002"
    prepare(
        tmp_path,
        watch={
            due: aged(3),
            waiting: aged(3, kev_only=True, source_id="b", last_eval=NOW - 60),
        },
    )
    clock = Clock()
    net = Scored(clock)
    net.cost[f"{core.CVE_ORG_URL}{due}"] = 500
    cfg = config(tmp_path, ids=("a", "b"))
    for _ in range(2):
        assert run(cfg, net, clock) == 0
    state = stored(tmp_path)
    assert state["watch"][waiting]["kev_only"] is False, "the waiting CVE was measured on the second pass"
    entry = state["watch"][due]
    assert entry["last_eval"] == NOW, "the cut re-score had its turn: it is due again after the next interval"
    assert (entry["enrich"]["state"], entry["enrich"]["tries"]) == (enrichment.DEFERRED, 0)


@pytest.mark.parametrize("seconds", [12, 13], ids=["answers_with_nothing_left", "is_cut"])
def test_a_daily_re_score_whose_epss_request_spends_the_budget_takes_its_turn_and_frees_the_drain(tmp_path, seconds):
    """The EPSS request is made before any CVE.org lookup, so it can be what uses up the refresh share (12 s of a one
    minute budget). The due CVE was named in it: without a turn it is due, and first, in every pass."""
    due, waiting = "CVE-2026-6001", "CVE-2026-6002"
    prepare(
        tmp_path,
        watch={
            due: aged(3),
            waiting: aged(3, kev_only=True, source_id="b", last_eval=NOW - 60),
        },
    )
    clock = Clock()
    net = Scored(clock)
    net.cost[f"{core.EPSS_URL}{due}"] = seconds
    cfg = config(tmp_path, ids=("a", "b"), pass_budget="1m")
    start = len(net.calls)
    assert run(cfg, net, clock) == 0
    assert looked_up(net, start) == [], "the request spent the refresh share: no CVE.org lookup began"
    state = stored(tmp_path)
    entry = state["watch"][due]
    assert entry["last_eval"] == NOW, "the due CVE had its turn: it is due again after the next interval"
    assert (entry["enrich"]["state"], entry["enrich"]["tries"]) == (enrichment.DEFERRED, 0)
    assert state["watch"][waiting]["kev_only"] is True and state["watch"][waiting]["enrich"]["at"] == 0
    assert "enrich_cursor" not in state, "the drain never began, so it took no turn"
    start = len(net.calls)
    assert run(cfg, net, clock) == 0
    assert looked_up(net, start) == [waiting], "the drain has the refresh share to itself"
    assert stored(tmp_path)["watch"][waiting]["kev_only"] is False


def test_a_drain_batch_whose_epss_request_spends_the_budget_takes_its_turn_and_the_cves_behind_it_are_reached(tmp_path):
    """One EPSS request names the ten CVEs of a drain. When it uses up the refresh share, none of them could begin; left
    where they were they would be the first ten in every pass, and the seven behind them would never be asked."""
    cfg, net, clock = delivered_advisories(tmp_path, big=25, small=12)
    state = stored(tmp_path)
    assert (len(capped(state, "a")), len(capped(state, "b"))) == (15, 2)
    now = int(clock.now)
    picks = enrichment.select(state, now)
    behind = capped(state) - set(picks)
    assert len(picks) == enrichment.PER_PASS and len(behind) == 7
    net.cost[f"{core.EPSS_URL}{picks[0]}"] = 500  # longer than the refresh share, and only the request that names these
    start = len(net.calls)
    assert run(cfg, net, clock) == 0
    assert looked_up(net, start) == [], "the request spent the refresh share: no lookup began"
    state = stored(tmp_path)
    assert capped(state) == set(picks) | behind, "nothing was measured"
    for cve in picks:
        marker = state["watch"][cve]["enrich"]
        assert (marker["state"], marker["tries"], marker["at"]) == (enrichment.DEFERRED, 0, now)
    assert all("enrich" not in state["watch"][cve] for cve in behind), "the CVEs behind it never began"
    assert state["enrich_cursor"] == state["watch"][picks[-1]]["source_id"], "the batch took its turn"
    assert run(cfg, net, clock) == 0
    assert not capped(stored(tmp_path)) & behind, "the CVEs that waited behind the batch are measured next"


def test_a_catalogue_that_keeps_using_its_whole_allowance_leaves_the_re_scores_and_the_drain_their_share(tmp_path):
    """The catalogue is one request at the head of the refresh stage, which is 120 s at the default budget. A response
    that keeps trickling in, or any request that costs more than the stage, took all of it on every pass: no re-score
    and no drain lookup could begin, so the work that was owed never moved. The catalogue may take half of what the
    stage has left, and the other half goes to the work behind it."""
    due = {f"CVE-2026-{6000 + n}": aged(3) for n in range(25)}
    waiting = {
        f"CVE-2026-{7000 + n}": aged(3, kev_only=True, source_id="ab"[n % 2], last_eval=NOW - 60) for n in range(25)
    }
    prepare(tmp_path, watch={**due, **waiting})
    clock = Clock()
    net = Scored(clock)
    net.cost[core.KEV_URL] = 500  # longer than the whole stage, so every pass cuts it
    cfg = config(tmp_path, ids=("a", "b"))  # the default budget: ten minutes, and a refresh stage of two
    rescored = drained = 0
    for per_pass in (10, 10, 5):  # the caps of one pass, until nothing is left of either kind of work
        start, before = len(net.calls), clock.now
        assert run(cfg, net, clock) == 0
        assert len(looked_up(net, start)) == 2 * per_pass, "a batch of re-scores and a batch of the drain both began"
        assert net.calls[start:].count(core.KEV_URL) == 1, "and the catalogue is still asked for on every pass"
        assert clock.now - before == pytest.approx(60, abs=1), "it was cut at half of the stage, not at its end"
        state = stored(tmp_path)
        assert "outcome" not in state["runs"][-1], "a catalogue that was cut does not make the pass incomplete"
        rescored, drained = rescored + per_pass, drained + per_pass
        assert sum(state["watch"][cve]["last_eval"] > NOW - DAY for cve in due) == rescored, "the due CVEs advanced"
        assert len(capped(state)) == 25 - drained, "and so did the capped ones"
        if drained < 25:
            assert state["enrich_cursor"] == "b", "the drain took its turn"


def test_a_catalogue_that_is_cut_still_promotes_from_its_cached_copy(tmp_path):
    """The allowance cuts the request at half of the stage, and a cut is a failed fetch like any other. The copy that
    an earlier pass cached still escalates what it lists, and a failed fetch never replaces it."""
    from advisory_radar.kev import KEV_CACHE_SCHEMA

    cve = "CVE-2026-9001"  # listed by the cached copy only: the fake catalogue lists CVE-2020-0001
    prepare(tmp_path, watch={cve: aged(1, kev_only=True, last_eval=NOW - 60)})
    cache = tmp_path / "kev.json"
    save_state(cache, {"schema": KEV_CACHE_SCHEMA, "etag": "e0", "last_modified": "", "cves": [cve]})
    kept = cache.read_bytes()
    clock = Clock()
    net = Scored(clock)
    net.cost[core.KEV_URL] = 500
    assert run(config(tmp_path, ids=("a",)), net, clock) == 0
    assert net.calls.count(core.KEV_URL) == 1, "the catalogue was asked for once"
    assert clock.now - NOW == pytest.approx(60, abs=1), "and cut at half of the stage, not at its end"
    assert [(post["ids"], post["tag"]) for post in net.posts if post["kind"] == "escalation"] == [([cve], "critical")]
    assert cache.read_bytes() == kept, "the cut request did not replace the cached copy"


def test_a_failed_lookup_is_recorded_waits_a_day_and_does_not_hold_the_others_back(tmp_path):
    cfg, net, clock = delivered_advisories(tmp_path)
    target = sorted(capped(stored(tmp_path), "a"))[3]
    net.down.add(target)
    assert run(cfg, net, clock) == 0
    state = stored(tmp_path)
    marker = state["watch"][target]["enrich"]
    assert (marker["state"], marker["tries"]) == (enrichment.FAILED, 1)
    assert state["watch"][target]["kev_only"] is True, "a failed lookup measured nothing"
    assert len(capped(state)) == 27 - (enrichment.PER_PASS - 1), "the other nine were measured"
    start = len(net.calls)
    assert run(cfg, net, clock) == 0
    assert target not in looked_up(net, start), "a failed lookup is not repeated on every pass"
    net.down.clear()
    clock.advance(DAY)
    for _ in range(3):
        assert run(cfg, net, clock) == 0
    state = stored(tmp_path)
    assert state["watch"][target]["kev_only"] is False and "enrich" not in state["watch"][target]
    assert capped(state) == set()


def test_a_kev_listed_capped_cve_escalates_on_the_pass_that_sees_it_not_on_its_daily_clock():
    cve = "CVE-2026-9001"
    state = core.new_state()
    state["watch"][cve] = {
        "since": NOW - 3600,
        "last_eval": NOW - 60,
        "level": "warning",
        "kev_only": True,
        "title": "big advisory",
        "link": "https://vendor.example.com/big",
    }

    class Intel:
        def cves(self, cves, force=False, deferred=None):
            raise AssertionError("positive KEV evidence needs no lookup")

    core.reevaluate(state, Intel(), frozenset({cve}), True, NOW, "", thresholds=DEFAULT_THRESHOLDS)
    assert [(entry["cves"], entry["tag"]) for entry in state["pending"]] == [([cve], "critical")]
    core.reevaluate(state, Intel(), frozenset(), True, NOW, "", thresholds=DEFAULT_THRESHOLDS)
    assert len(state["pending"]) == 1, "a catalogue that does not list it escalates nothing"


def test_kev_evidence_is_acted_on_in_the_pass_even_when_every_lookup_is_deferred(tmp_path):
    cve = "CVE-2020-0001"  # the one CVE the fake catalogue lists
    prepare(
        tmp_path,
        watch={
            cve: {
                "since": NOW - 3600,
                "last_eval": NOW - 60,
                "level": "warning",
                "judged": "warning",
                "kev_only": True,
                "title": "big advisory",
                "link": "https://vendor.example.com/big",
                "source_id": "a",
            }
        },
    )
    clock = Clock()
    net = Scored(clock)
    net.cost["cveawg.mitre.org"] = 500  # no lookup fits the refresh share
    assert run(config(tmp_path, ids=("a",)), net, clock) == 0
    assert [(post["ids"], post["tag"]) for post in net.posts if post["kind"] == "escalation"] == [([cve], "critical")]
    entry = stored(tmp_path)["watch"][cve]
    assert entry["level"] == "critical" and entry["kev_only"] is True, "the lookups are still owed"
    assert enrichment.outstanding(entry) == enrichment.DEFERRED


def test_an_item_naming_a_kev_cve_is_sent_critical_after_the_budget_is_spent(tmp_path):
    prepare(tmp_path)
    clock = Clock()
    net = Scored(clock)
    # The plain item is the older one, so it is reached first and spends the whole budget.
    net.feeds["https://a.example.com/feed"] = rss(
        ("plain", ["CVE-2026-1001"], 3), ("exploited", ["CVE-2020-0001", "CVE-2026-1002", "CVE-2026-1003"], 2)
    )
    net.cost["cveawg.mitre.org"] = 700
    assert run(config(tmp_path, ids=("a",)), net, clock) == 0
    state = stored(tmp_path)
    assert [(post["ids"][0], post["tag"]) for post in net.posts] == [("CVE-2020-0001", "critical")]
    assert [row["guid"] for row in state["carry"]["a"]] == ["a:plain"], "the plain item still waits for a lookup"
    assert state["runs"][-1]["outcome"] == "incomplete"
    entry = state["watch"]["CVE-2020-0001"]
    assert entry["level"] == "critical" and entry["kev_only"] is True, "its CVEs are watched and measured later"
    assert state["watch"]["CVE-2026-1002"]["kev_only"] is True and state["watch"]["CVE-2026-1003"]["kev_only"] is True
    net.cost.clear()
    start = len(net.calls)
    assert run(config(tmp_path, ids=("a",)), net, clock) == 0
    assert {"CVE-2020-0001", "CVE-2026-1002", "CVE-2026-1003"} <= set(looked_up(net, start))
    assert capped(stored(tmp_path)) == set()


def test_the_cursor_gives_every_source_its_turn_and_survives_a_restart():
    state = core.new_state()
    names = [f"s{n:02d}" for n in range(12)]
    for index, name in enumerate(names):
        for second in range(3):  # three turns of ``PER_PASS`` need 30 waiting CVEs, so every turn is a full one
            state["watch"][f"CVE-2026-{index:02d}{second}"] = {
                "since": NOW - DAY,
                "last_eval": NOW - 60,
                "level": "warning",
                "kev_only": True,
                "source_id": name,
                "title": "t",
                "link": "https://vendor.example.com/x",
            }
    first_turn: dict[str, int] = {}
    for number in (1, 2, 3):
        state = json.loads(json.dumps(state))  # a restart: the document is all that is kept
        picks = enrichment.select(state, NOW)
        assert len(picks) == enrichment.PER_PASS and len(set(picks)) == len(picks)
        for cve in picks:
            first_turn.setdefault(state["watch"][cve]["source_id"], number)
            enrichment.record(state["watch"][cve], enrichment.MEASURED, NOW)
        enrichment.served(state, picks, {cve: enrichment.MEASURED for cve in picks})
    assert set(first_turn) == set(names), "no source is left out"
    assert max(first_turn.values()) == 2, "with more sources than the cap, the cursor serves the unserved ones first"


def test_a_pass_the_budget_ended_does_not_move_the_cursor_past_a_source_it_never_served():
    state = core.new_state()
    for name in ("a", "b", "c"):
        state["watch"][f"CVE-2026-0{name}"] = {"since": NOW, "last_eval": NOW, "kev_only": True, "source_id": name}
    picks = enrichment.select(state, NOW)
    assert picks == ["CVE-2026-0a", "CVE-2026-0b", "CVE-2026-0c"]
    enrichment.served(state, picks, {picks[0]: enrichment.MEASURED, picks[1]: enrichment.DEFERRED})
    assert state["enrich_cursor"] == "a", "only the lookup that was made counts as a turn"
    enrichment.served(state, picks, {pick: enrichment.DEFERRED for pick in picks})
    assert state["enrich_cursor"] == "a", "a pass that made no lookup moves nothing"


def test_an_interrupted_lookup_takes_a_turn_and_goes_behind_the_rest_without_counting_a_try():
    state = core.new_state()
    for name, cve in (("a", "CVE-2026-0001"), ("a", "CVE-2026-0002"), ("b", "CVE-2026-0003")):
        state["watch"][cve] = {"since": NOW - DAY, "last_eval": NOW, "kev_only": True, "source_id": name}
    picks = enrichment.select(state, NOW)
    assert picks == ["CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0002"]
    outcomes = {"CVE-2026-0001": enrichment.INTERRUPTED, "CVE-2026-0003": enrichment.DEFERRED}
    enrichment.record(state["watch"]["CVE-2026-0001"], enrichment.INTERRUPTED, NOW)
    enrichment.served(state, picks, outcomes)
    assert state["enrich_cursor"] == "a", "the lookup that began is a turn, though it did not finish"
    marker = state["watch"]["CVE-2026-0001"]["enrich"]
    assert marker == {"state": enrichment.DEFERRED, "since": NOW - DAY, "tries": 0, "at": NOW}
    assert enrichment.outstanding(state["watch"]["CVE-2026-0001"]) == enrichment.DEFERRED
    assert enrichment.select(state, NOW + 1) == ["CVE-2026-0003", "CVE-2026-0002", "CVE-2026-0001"]
    enrichment.record(state["watch"]["CVE-2026-0001"], enrichment.DEFERRED, NOW + 2)
    assert state["watch"]["CVE-2026-0001"]["enrich"]["at"] == NOW, "a later deferral does not give the turn back"


def test_intel_tells_a_lookup_the_budget_cut_from_one_it_never_started():
    spent = False

    def http(method, url, headers, body):
        nonlocal spent
        if url.startswith(core.CVE_ORG_URL):
            spent = True  # this request is the one that outlasts the budget
            return 0, {}, b""
        rows = [{"cve": cve, "epss": "0.01", "percentile": "0.40"} for cve in url.split("cve=", 1)[1].split(",")]
        return 200, {}, json.dumps({"data": rows}).encode()

    intel = core.Intel(http, {}, lambda: 0.0, lambda seconds: None, remaining=lambda: -1.0 if spent else 100.0)
    deferred: set[str] = set()
    facts = intel.cves(["CVE-2026-4001", "CVE-2026-4002"], deferred=deferred)
    assert deferred == {"CVE-2026-4001", "CVE-2026-4002"} and not any(fact.complete for fact in facts.values())
    assert {cve for cve, fact in facts.items() if fact.interrupted} == {"CVE-2026-4001"}, (
        "the second was never asked, so it is deferred and no more"
    )


@pytest.mark.parametrize("answers", [True, False], ids=["answers_with_nothing_left", "is_cut"])
def test_intel_marks_every_cve_of_an_epss_request_that_spends_the_budget_interrupted(answers):
    spent = False
    asked: list[str] = []

    def http(method, url, headers, body):
        nonlocal spent
        asked.append(url)
        assert url.startswith(core.EPSS_URL), "no CVE.org lookup can begin once the budget is spent"
        spent = True  # this request is the one that uses up what is left
        if not answers:
            return 0, {}, b""
        rows = [{"cve": cve, "epss": "0.01", "percentile": "0.40"} for cve in url.split("cve=", 1)[1].split(",")]
        return 200, {}, json.dumps({"data": rows}).encode()

    intel = core.Intel(http, {}, lambda: 0.0, lambda seconds: None, remaining=lambda: -1.0 if spent else 100.0)
    named = ["CVE-2026-4001", "CVE-2026-4002"]
    deferred: set[str] = set()
    facts = intel.cves(named, deferred=deferred)
    assert len(asked) == 1 and deferred == set(named) and not any(fact.complete for fact in facts.values())
    assert {cve for cve, fact in facts.items() if fact.interrupted} == set(named), "the one request named both"
    later: set[str] = set()
    facts = intel.cves(["CVE-2026-4003"], deferred=later)
    assert len(asked) == 1 and later == {"CVE-2026-4003"}, "a call that finds the budget spent asks nothing"
    assert not facts["CVE-2026-4003"].interrupted, "and what never began is only deferred"


def test_intel_does_not_call_a_failed_epss_request_interrupted_while_time_is_left():
    def http(method, url, headers, body):
        if url.startswith(core.EPSS_URL):
            return 500, {}, b""  # the provider failed; the budget is not what ended it
        metric = {"cvssV3_1": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N"}}
        record = {"cveMetadata": {"cveId": url.rsplit("/", 1)[1], "state": "PUBLISHED"}}
        record["containers"] = {"cna": {"metrics": [metric]}}
        return 200, {}, json.dumps(record).encode()

    intel = core.Intel(http, {}, lambda: 0.0, lambda seconds: None, remaining=lambda: 100.0)
    deferred: set[str] = set()
    fact = intel.cves(["CVE-2026-4001"], deferred=deferred)["CVE-2026-4001"]
    assert not fact.complete and not fact.interrupted and deferred == set(), "a provider failure is not a budget cut"


def test_intel_clamps_nvd_wait_when_monotonic_clock_moves_backwards():
    now = 100.0
    slept: list[float] = []
    intel = core.Intel(lambda *_: (404, {}, b""), {}, lambda: 0.0, slept.append, monotonic=lambda: now)
    now = 50.0  # elapsed < 0 must fall back to the full pace
    assert intel._nvd("CVE-2026-4001") == (True, None, False)
    assert slept == [core.NVD_PACE_SECONDS]


def test_intel_skips_nvd_wait_after_pace_elapsed_during_prior_work():
    now = 10.0
    slept: list[float] = []
    intel = core.Intel(lambda *_: (404, {}, b""), {}, lambda: 0.0, slept.append, monotonic=lambda: now)
    now += core.NVD_PACE_SECONDS
    assert intel._nvd("CVE-2026-4001") == (True, None, False)
    assert slept == []


def test_intel_updates_nvd_timestamp_after_http_error_and_exception():
    now = 10.0
    slept: list[float] = []
    calls = 0

    def http(method, url, headers, body):
        nonlocal calls, now
        calls += 1
        if calls == 1:
            now = 23.0
            return 500, {}, b""
        if calls == 2:
            now = 30.0
            raise RuntimeError("boom")
        return 404, {}, b""

    intel = core.Intel(http, {}, lambda: 0.0, slept.append, monotonic=lambda: now)

    now = 20.0
    assert intel._nvd("CVE-2026-4001") == (False, None, False)
    assert intel._nvd_wait() == core.NVD_PACE_SECONDS

    now = 25.0  # 2s after the failed 500 finished at t=23
    with pytest.raises(RuntimeError, match="boom"):
        intel._nvd("CVE-2026-4002")
    assert intel._nvd_wait() == core.NVD_PACE_SECONDS

    now = 31.0  # 1s after the exception finished at t=30
    assert intel._nvd("CVE-2026-4003") == (True, None, False)
    assert slept == [pytest.approx(core.NVD_PACE_SECONDS - 2.0), pytest.approx(core.NVD_PACE_SECONDS - 1.0)]


def test_the_window_stretches_to_thirty_days_only_for_entries_with_outstanding_enrichment():
    def watched(age: int, **extra) -> dict:
        return {
            "since": NOW - age * DAY,
            "last_eval": NOW,
            "level": "warning",
            "title": "t",
            "link": "https://vendor.example.com/x",
            **extra,
        }

    failing = {"state": "failed", "since": NOW - 5 * DAY, "tries": 3, "at": NOW - DAY}
    waiting = {"state": "deferred", "since": NOW - DAY, "tries": 0, "at": 0}
    state = core.new_state()
    state["watch"] = {
        "CVE-2026-0001": watched(20, kev_only=True),
        "CVE-2026-0002": watched(20, kev_only=False),
        "CVE-2026-0003": watched(31, kev_only=True),
        "CVE-2026-0004": watched(29, kev_only=False, enrich=failing),
        "CVE-2026-0005": watched(13, kev_only=False),
        "CVE-2026-0006": watched(15, enrich=waiting),
        "CVE-2026-0007": watched(15, enrich="damaged"),
    }
    core._prune(state, NOW)
    assert set(state["watch"]) == {"CVE-2026-0001", "CVE-2026-0004", "CVE-2026-0005", "CVE-2026-0006"}
    assert enrichment.EXTENDED_WINDOW == 30 * DAY and core.REEVAL_WINDOW == 14 * DAY


def test_coverage_counts_each_state_and_the_oldest_wait_and_ignores_damaged_entries():
    def watched(age: int, **extra) -> dict:
        return {"since": NOW - age * DAY, "kev_only": False, **extra}

    watch = {
        "CVE-2026-0001": watched(1),
        "CVE-2026-0002": watched(2),
        "CVE-2026-0003": watched(3, kev_only=True),
        "CVE-2026-0004": watched(6, kev_only=True),
        "CVE-2026-0005": watched(9, kev_only=True, enrich={"state": "deferred", "since": NOW - 2 * DAY}),
        "CVE-2026-0006": watched(4, enrich={"state": "failed", "since": NOW - 3 * DAY, "tries": 2, "at": NOW}),
        "CVE-2026-0007": "damaged",
    }
    coverage = enrichment.coverage(watch, NOW)
    assert coverage == enrichment.Coverage(measured=2, kev_only=2, deferred=1, failed=1, oldest_age=6 * DAY)
    assert coverage.outstanding == 4
    assert enrichment.coverage(None, NOW) == enrichment.Coverage(0, 0, 0, 0, None)


def test_a_state_written_before_the_drain_existed_still_loads_and_is_drained(tmp_path):
    cve = "CVE-2026-7001"
    prepare(
        tmp_path,
        watch={
            cve: {
                "since": NOW - 5 * DAY,
                "last_eval": NOW - 3600,
                "level": "warning",
                "judged": "warning",
                "kev_only": True,
                "cvss": None,
                "title": "an advisory delivered by an older version",
                "link": "https://vendor.example.com/old",
                "thresholds": list(DEFAULT_THRESHOLDS.snapshot()),
            }
        },
    )
    clock = Clock()
    net = Scored(clock)
    assert run(config(tmp_path, ids=("a",)), net, clock) == 0
    entry = stored(tmp_path)["watch"][cve]
    assert entry["kev_only"] is False and "enrich" not in entry
    assert cve in looked_up(net)


def aged(age_days: int, **extra) -> dict:
    """A watch entry whose message is ``age_days`` old, as an earlier pass would have left it on disk."""
    return {
        "since": NOW - age_days * DAY,
        "last_eval": NOW - age_days * DAY,
        "level": "warning",
        "judged": "warning",
        "kev_only": False,
        "cvss": None,
        "title": "an advisory",
        "link": "https://vendor.example.com/old",
        "thresholds": list(DEFAULT_THRESHOLDS.snapshot()),
        "source_id": "a",
        **extra,
    }


def test_a_capped_entry_is_kept_and_drained_past_fourteen_days_then_follows_the_ordinary_window(tmp_path):
    capped_cve, measured_cve = "CVE-2026-8001", "CVE-2026-8002"
    prepare(tmp_path, watch={capped_cve: aged(20, kev_only=True), measured_cve: aged(20)})
    clock = Clock()
    net = Scored(clock)
    cfg = config(tmp_path, ids=("a",))
    assert run(cfg, net, clock) == 0  # each pass loads the document from disk: this is a restart
    state = stored(tmp_path)
    assert set(state["watch"]) == {capped_cve}, "20 days is past the window, and only the capped entry owes enrichment"
    assert capped_cve in looked_up(net) and measured_cve not in looked_up(net)
    assert state["watch"][capped_cve]["kev_only"] is False and "enrich" not in state["watch"][capped_cve]
    assert run(cfg, net, clock) == 0
    assert stored(tmp_path)["watch"] == {}, "once measured, the entry is held to the ordinary 14 days again"


def test_an_entry_whose_lookups_keep_failing_is_dropped_at_thirty_days(tmp_path):
    cve = "CVE-2026-8003"
    prepare(tmp_path, watch={cve: aged(29, kev_only=True)})
    clock = Clock()
    net = Scored(clock)
    net.down.add(cve)
    cfg = config(tmp_path, ids=("a",))
    assert run(cfg, net, clock) == 0
    marker = stored(tmp_path)["watch"][cve]["enrich"]
    assert (marker["state"], marker["tries"]) == (enrichment.FAILED, 1), "29 days old and still owed: kept, and tried"
    clock.advance(2 * DAY)
    assert run(cfg, net, clock) == 0
    assert stored(tmp_path)["watch"] == {}, "past 30 days nothing is kept, whatever is outstanding"


class Listed(Scored):
    """``Scored`` with a chosen KEV catalogue (CVE -> days before NOW it was added) and a channel that can refuse."""

    def __init__(self, clock: Clock, **listed: int) -> None:
        super().__init__(clock)
        self.listed: dict[str, int] = listed
        self.refuse: set[str] = set()
        self.kev_status = 200

    def __call__(self, method, url, headers, body):
        status, headers_, payload = super().__call__(method, url, headers, body)
        if method == "POST" and json.loads(body)["ids"][0] in self.refuse:
            self.posts.pop()
            return 500, {}, b""
        if url == core.KEV_URL:
            rows = [
                {"cveID": cve, "dateAdded": time.strftime("%Y-%m-%d", time.gmtime(NOW - age * DAY))}
                for cve, age in {"CVE-2020-0001": 900, **self.listed}.items()
            ]
            return self.kev_status, {}, json.dumps({"vulnerabilities": rows}).encode()
        return status, headers_, payload

    def told(self) -> list[str]:
        """The CVE of every escalation the channel accepted, in order."""
        return [post["ids"][0] for post in self.posts if post["kind"] == "escalation"]


LATE = "CVE-2099-1001"
OTHER = "CVE-2099-1002"


def on_record(age_days: int, outcome: str = "delivered", tag: str = "warning", cve: str = LATE, **event) -> dict:
    """The ``seen`` and ``deliveries`` that one CVE first seen ``age_days`` ago left behind, in this release's form."""
    at = NOW - age_days * DAY
    if outcome not in ("delivered", "dropped"):
        return {"seen": {cve: {"at": at, "outcome": outcome}}}
    snapshot = {
        "kind": "new",
        "tag": tag,
        "ids": [cve],
        "cves": [cve],
        "levels": {cve: tag},
        "scores": {cve: 9.8},
        "source": "Example Server advisory",
        "source_id": "a",
        "link": "https://vendor.example.com/first",
        "at": at,
        "queued_at": at,
        "outcome": outcome,
        "kev_cves": [],
        **event,
    }
    kept = {key: value for key, value in snapshot.items() if value is not None}
    return {"seen": {cve: {"at": at, "outcome": outcome, "delivery": "d1"}}, "deliveries": {"d1": kept}}


@pytest.mark.parametrize(
    ("outcome", "tag", "quoted", "title"),
    [
        ("delivered", "warning", "sent as a warning (2026-04-04)", "Example Server advisory"),
        ("delivered", "critical", "sent as critical (2026-04-04)", "Example Server advisory"),
        ("dropped", "warning", "recorded (2026-04-04)", "Example Server advisory"),
        ("backlog", "", "recorded as older news and not sent (2026-04-04)", LATE),
        ("suppressed", "", "recorded and not sent (2026-04-04)", LATE),
    ],
)
def test_a_kev_addition_long_after_the_watch_ended_is_reported_exactly_once(tmp_path, outcome, tag, quoted, title):
    prepare(tmp_path, **on_record(200, outcome, tag))
    clock = Clock()
    net = Listed(clock, **{LATE: 0})
    cfg = config(tmp_path, ids=("a",))
    assert run(cfg, net, clock) == 0
    assert net.told() == [LATE]
    [post] = net.posts
    assert post["tag"] == "critical" and "exploited (CISA KEV)" in post["body"]
    assert post["title"].startswith(f"NOW EXPLOITED: {title} - ") and f"Previously {quoted}" in post["body"]
    for _ in range(3):
        clock.advance(DAY)
        assert run(cfg, net, clock) == 0
    assert net.told() == [LATE], "told once, and never again"


@pytest.mark.parametrize(
    ("level", "quoted"),
    [
        ("critical", "sent as critical (2026-04-04)"),
        ("warning", "sent as a warning (2026-04-04)"),
        ("suppressed", "recorded and not sent (2026-04-04)"),
        (None, "recorded (2026-04-04)"),
    ],
)
def test_a_late_addition_quotes_the_level_of_its_own_cve_and_not_of_the_whole_message(tmp_path, level, quoted):
    other = "CVE-2099-1002"
    levels = {other: "critical"} | ({LATE: level} if level else {})
    prepare(tmp_path, **on_record(200, tag="critical", ids=[other, LATE], cves=[other, LATE], levels=levels))
    clock = Clock()
    net = Listed(clock, **{LATE: 0})
    assert run(config(tmp_path, ids=("a",)), net, clock) == 0
    [post] = net.posts
    assert f"Previously {quoted}" in post["body"].replace("\\", "")


@pytest.mark.parametrize(
    ("record", "added"),
    [
        (on_record(200, "filtered"), 0),
        (on_record(3, "backlog"), 10),  # a new installation: the addition is older than the first sight
        (on_record(200), 31),
        (on_record(0, "delivered", "critical", kev_cves=[LATE]), 0),  # listed when its first message was classified
        ({}, 0),  # never seen here
    ],
)
def test_a_kev_addition_that_is_not_news_here_sends_nothing(tmp_path, record, added):
    prepare(tmp_path, **record)
    clock = Clock()
    net = Listed(clock, **{LATE: added})
    assert run(config(tmp_path, ids=("a",)), net, clock) == 0
    assert net.posts == []


@pytest.mark.parametrize("seeded", [True, False])  # recorded by the classification, or by the first read of a feed
@pytest.mark.parametrize(
    ("listed", "readable", "told"),
    [
        (True, True, []),
        (False, True, [LATE]),  # added later on the day of the first sight
        (True, False, [LATE]),  # nobody could tell that it was listed already, and a miss costs more
    ],
)
def test_history_first_seen_on_the_day_of_the_addition_is_reported_only_if_it_was_not_listed_yet(
    tmp_path, seeded, listed, readable, told
):
    prepare(tmp_path, seeded={"a": True} if seeded else {})
    clock = Clock()
    net = Listed(clock, **({LATE: 0} if listed else {}))
    net.kev_status = 200 if readable else 503
    net.feeds["https://a.example.com/feed"] = advisory("old", [LATE], hours=24 * 60)
    cfg = config(tmp_path, ids=("a",))
    assert run(cfg, net, clock) == 0
    marker = {"kev": True} if listed and readable else {}
    assert stored(tmp_path)["seen"][LATE] == {"at": NOW, "outcome": "backlog", **marker}
    assert net.posts == []
    net.listed[LATE], net.kev_status = 0, 200
    for _ in range(3):
        assert run(cfg, net, clock) == 0
        clock.advance(DAY)
    assert net.told() == told and len(net.posts) == len(told)


def test_a_cve_listed_when_it_is_classified_gets_no_second_message(tmp_path):
    prepare(tmp_path, seeded={"a": True})
    clock = Clock()
    net = Listed(clock, **{LATE: 0})
    net.feeds["https://a.example.com/feed"] = advisory("fresh", [LATE, "CVE-2099-1002"])
    cfg = config(tmp_path, ids=("a",))
    for _ in range(3):
        assert run(cfg, net, clock) == 0
        clock.advance(DAY)
    assert [(post["kind"], post["tag"]) for post in net.posts] == [("new", "critical")]
    [event] = stored(tmp_path)["deliveries"].values()
    assert event["kev_cves"] == [LATE], "the event names the listed CVE only"


@pytest.mark.parametrize("level", ["warning", "critical"])
def test_the_re_evaluation_and_the_sweep_never_both_report_one_addition(tmp_path, level):
    """Inside the 14 days: due for its daily re-score, both would find the addition in the same pass."""
    prepare(tmp_path, watch={LATE: aged(3, level=level, judged=level, cvss=7.5)}, **on_record(3, "delivered", level))
    clock = Clock()
    net = Listed(clock, **{LATE: 0})
    cfg = config(tmp_path, ids=("a",))
    for _ in range(3):
        assert run(cfg, net, clock) == 0
        clock.advance(DAY)
    assert net.told() == [LATE]
    assert stored(tmp_path)["watch"][LATE]["level"] == "critical"


def test_an_addition_while_the_first_message_waits_in_quiet_hours_is_told_once_afterwards(tmp_path):
    prepare(tmp_path, seeded={"a": True})
    hour = time.localtime(NOW).tm_hour
    clock = Clock()
    net = Listed(clock)
    net.feeds["https://a.example.com/feed"] = advisory("held", [LATE])
    quiet = f"{hour:02}:00-{(hour + 9) % 24:02}:00"
    cfg = config(tmp_path, ids=("a",), quiet_hours=quiet)
    assert run(cfg, net, clock) == 0
    assert net.posts == [] and len(stored(tmp_path)["pending"]) == 1
    net.listed[LATE] = 0
    clock.advance(9 * 3600)  # the window is over, and in UTC it is the day after the addition
    for _ in range(4):
        assert run(cfg, net, clock) == 0
        clock.advance(DAY)
    assert [(post["kind"], post["tag"]) for post in net.posts] == [("new", "warning"), ("escalation", "critical")]


def test_quiet_hours_do_not_hold_a_late_kev_addition(tmp_path):
    prepare(tmp_path, **on_record(200))
    hour = time.localtime(NOW).tm_hour
    clock = Clock()
    net = Listed(clock, **{LATE: 0})
    assert run(config(tmp_path, ids=("a",), quiet_hours=f"{hour:02}:00-{(hour + 2) % 24:02}:00"), net, clock) == 0
    assert net.told() == [LATE]


def test_a_late_addition_is_told_only_by_a_delivery(tmp_path):
    """Refused, it stays queued once; parked, it waits for the operator; dropped, it is never queued again."""
    prepare(tmp_path, **on_record(200))
    clock = Clock()
    net = Listed(clock, **{LATE: 0})
    net.refuse.add(LATE)
    cfg = config(tmp_path, ids=("a",))
    for _ in range(5):
        run(cfg, net, clock)
        state = stored(tmp_path)
        assert len(state["pending"]) + len(state["parked"]) == 1, "one message, however many passes"
    assert len(state["parked"]) == 1
    assert core.manage_parked(cfg.store(), False, int(clock.now)) == 0
    net.refuse.clear()
    assert run(cfg, net, clock) == 0
    assert net.told() == [], "the operator's drop is not undone by the next pass"
    clock.advance(DAY)
    for _ in range(3):
        assert run(cfg, net, clock) == 0
        clock.advance(DAY)
    assert net.told() == [], "nor by a later one"


@pytest.mark.parametrize("accepted", [(), ("ops",)])
def test_a_dropped_escalation_is_final_whether_or_not_a_channel_accepted_it(tmp_path, accepted):
    state = core.new_state()
    state["seen"][LATE] = {"at": NOW - 200 * DAY, "outcome": "backlog"}
    core.sweep_kev(state, {LATE: NOW // DAY - 2}, NOW - 2 * DAY, thresholds=DEFAULT_THRESHOLDS)
    [entry] = state["pending"]
    core._delivered(state, entry, NOW - 2 * DAY, outcome="dropped", delivered_to=accepted)
    prepare(tmp_path, seen=state["seen"], deliveries=state["deliveries"])
    clock = Clock()
    net = Listed(clock, **{LATE: 2})
    for _ in range(3):
        assert run(config(tmp_path, ids=("a",)), net, clock) == 0
        clock.advance(DAY)
    assert net.told() == []


def delivered_before(**entry):
    """A state in which one warning about ``LATE`` was delivered a day ago."""
    state = core.new_state()
    message = {
        "kind": "new",
        "tag": "warning",
        "title": "t",
        "body": "b",
        "ids": [LATE],
        "cves": [LATE],
        "levels": {},
        "kev": False,
        "kev_cves": [],
        **entry,
    }
    if entry.get("kev_cves", ()) is None:  # queued by an earlier release
        del message["kev_cves"]
    core._delivered(state, message, NOW - DAY, delivered_to=("ops",))
    return state


def swept(state, policy=None):
    core.sweep_kev(state, {LATE: NOW // DAY - 5}, NOW, thresholds=DEFAULT_THRESHOLDS, policy=policy)
    return [entry["cves"] for entry in state["pending"]]


def test_a_clock_that_is_later_than_the_first_sight_does_not_hide_an_addition():
    """The addition is five days old, and each message was delivered yesterday."""
    assert swept(delivered_before(queued_at=NOW - 2 * DAY)) == [], "seen after the addition"
    assert swept(delivered_before(queued_at=NOW - 9 * DAY)) == [[LATE]]
    assert swept(delivered_before(first_attempt_at=NOW - 2 * DAY)) == [[LATE]], "queued at an unknown earlier time"
    released = core._released({"parked_at": NOW - 2 * DAY})
    assert swept(delivered_before(**released)) == [[LATE]]
    assert swept(delivered_before()) == [[LATE]]
    assert swept(delivered_before(queued_at=NOW - 2 * DAY, kev_cves=None)) == [[LATE]], "queued before the upgrade"
    earlier_release = delivered_before(queued_at=NOW - 2 * DAY)
    for snapshot in earlier_release["deliveries"].values():
        del snapshot["kev_cves"]
    assert swept(earlier_release) == [[LATE]], "its clock may be a copy of a later one"


def test_the_level_of_a_message_about_several_cves_is_not_claimed_for_one_of_them():
    state = delivered_before(tag="critical", cves=[LATE, "CVE-2099-1002"], queued_at=NOW - 9 * DAY)
    assert swept(state) == [[LATE]]
    assert "sent as critical" not in state["pending"][0]["body"]
    alone = delivered_before(tag="critical", queued_at=NOW - 9 * DAY)
    assert swept(alone) == [[LATE]] and "sent as critical" in alone["pending"][0]["body"]


@pytest.mark.parametrize(
    ("products", "excluded", "told"),
    [(("nginx",), (), True), (("redis",), (), False), (("nginx", "redis"), ("redis",), False), ((), (), True)],
)
def test_an_addition_for_a_product_that_left_the_scope_is_not_reported(products, excluded, told):
    policy = watchlist.Policy(("*",), excluded, (watchlist.Product("nginx", ("nginx",), (), False),))
    state = delivered_before(queued_at=NOW - 9 * DAY, products=list(products))
    assert swept(state, policy) == ([[LATE]] if told else [])


def test_an_exclusion_counts_without_a_product_list():
    state = delivered_before(queued_at=NOW - 9 * DAY, products=["nginx"])
    assert swept(state, watchlist.Policy(("*",), ("nginx",), ())) == []
    assert swept(state, watchlist.Policy(("*",), (), ())) == [[LATE]]


def test_an_exclusion_is_matched_as_for_a_new_item():
    """The list names the product by an alias, and the exclusion need not be one of its ids."""
    products = (watchlist.Product("nodejs", ("node.js",), ("nodejs.example",), False),)
    for excluded in ("node.js", "nodejs"):
        state = delivered_before(queued_at=NOW - 9 * DAY, products=["nodejs"], source="Node.js security release")
        assert swept(state, watchlist.Policy(("*",), (excluded,), products)) == [], excluded
    state = delivered_before(queued_at=NOW - 9 * DAY, products=["nodejs"], source="Node.js security release")
    assert swept(state, watchlist.Policy(("*",), ("redis",), products)) == [[LATE]]


def test_an_addition_that_the_bound_held_back_does_not_age_out():
    cves = [f"CVE-2099-{4000 + n}" for n in range(core.KEV_SWEEP_PER_PASS + 1)]
    state = core.new_state()
    state["seen"] = {cve: {"at": NOW - 200 * DAY, "outcome": "backlog"} for cve in cves}
    added = dict.fromkeys(cves, NOW // DAY - 1)
    for later in (0, core.KEV_SWEEP_DAYS + 5, core.KEV_SWEEP_DAYS + 6):
        core.sweep_kev(state, {}, NOW, thresholds=DEFAULT_THRESHOLDS)  # the catalogue could not be read
        core.sweep_kev(state, added, NOW + later * DAY, thresholds=DEFAULT_THRESHOLDS)
    assert [entry["cves"] for entry in state["pending"]] == [[cve] for cve in cves]
    assert state["kev_waiting"] == []


def test_a_swept_message_is_stored_before_the_rest_of_the_pass(tmp_path, monkeypatch):
    prepare(tmp_path, **on_record(200))
    clock = Clock()

    def crash(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(pipeline, "_fetch_order", crash)
    with pytest.raises(KeyboardInterrupt):
        run(config(tmp_path, ids=("a",)), Listed(clock, **{LATE: 2}), clock)
    assert [entry["cves"] for entry in stored(tmp_path)["pending"]] == [[LATE]]


def test_a_burst_of_late_additions_is_spread_over_passes_without_losing_one(tmp_path):
    cves = [f"CVE-2099-{2000 + n}" for n in range(core.KEV_SWEEP_PER_PASS * 2 + 1)]
    at = NOW - 200 * DAY
    prepare(tmp_path, seen={cve: {"at": at, "outcome": "backlog"} for cve in cves})
    clock = Clock()
    net = Listed(clock, **dict.fromkeys(cves, 0))
    cfg = config(tmp_path, ids=("a",))
    for expected in (3, 6, 7, 7):
        assert run(cfg, net, clock) == 0
        assert len(net.told()) == expected
    assert sorted(net.told()) == cves


def test_a_refused_or_parked_escalation_for_another_reason_does_not_silence_the_addition(tmp_path):
    waiting = {
        "kind": "escalation",
        "tag": "critical",
        "ids": [LATE],
        "cves": [LATE],
        "levels": {},
        "kev": False,
        "title": "EPSS",
        "body": "b",
        "source": "s",
        "link": "",
        "queued_at": NOW - DAY,
        "attempts": 3,
        "first_attempt_at": NOW - DAY,
        "parked_at": NOW - DAY,
    }
    prepare(tmp_path, parked=[waiting], **on_record(200))
    clock = Clock()
    net = Listed(clock, **{LATE: 0})
    run(config(tmp_path, ids=("a",)), net, clock)
    assert net.told() == [LATE]
    assert len(stored(tmp_path)["parked"]) == 1


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        (on_record(0, "delivered", "critical", kev_cves=[LATE]), []),
        (on_record(0, "delivered", "critical"), [LATE]),
        # An earlier release wrote no ``kev_cves``. It made every listed CVE critical, so its level and its day answer.
        (on_record(0, "delivered", "critical", kev_cves=None), []),
        (on_record(0, "dropped", "critical", kev_cves=None), []),
        (on_record(1, "delivered", "critical", kev_cves=None), [LATE]),
        (on_record(0, "delivered", "warning", kev_cves=None), [LATE]),
        (on_record(0, "delivered", "critical", kev_cves=None, queued_at=None), [LATE]),
        # Its queue time was copied from a later moment, so the message may be older than the addition.
        (on_record(0, "delivered", "critical", kev_cves=None, queued_late=True), [LATE]),
        (on_record(0, "delivered", "critical", kev_cves=None, levels={LATE: "warning", OTHER: "critical"}), [LATE]),
        (on_record(0, "delivered", "critical", kev_cves=None, cves=[LATE, OTHER], levels={LATE: "critical"}), []),
    ],
)
def test_a_first_message_counts_when_it_reported_the_addition(tmp_path, record, expected):
    prepare(tmp_path, **record)
    clock = Clock()
    net = Listed(clock, **{LATE: 0})
    assert run(config(tmp_path, ids=("a",)), net, clock) == 0
    assert net.told() == expected


@pytest.mark.parametrize("outcome", ["delivered", "dropped", "waiting"])
def test_a_kev_escalation_of_an_earlier_release_is_not_repeated(tmp_path, outcome):
    record = on_record(10, kev_cves=None)
    escalation = {"kind": "escalation", "tag": "critical", "ids": [LATE], "cves": [LATE], "levels": {}, "source": "s"}
    escalation |= {"title": "t", "link": "", "queued_at": NOW - 2 * DAY}
    if outcome != "waiting":
        record["deliveries"]["d2"] = {**escalation, "at": NOW - 2 * DAY, "outcome": outcome}
    else:
        record["pending"] = [{**escalation, "body": "b", "kev": True}]
    prepare(tmp_path, **record)
    clock = Clock()
    net = Listed(clock, **{LATE: 2})
    cfg = config(tmp_path, ids=("a",))
    assert run(cfg, net, clock) == run(cfg, net, clock) == 0
    assert net.told() == ([LATE] if outcome == "waiting" else [])


def test_a_waiting_message_of_an_earlier_release_about_two_cves_reports_the_addition(tmp_path):
    """Delivering it must not mark its queue time as unsure: that would send the addition again in the next pass."""
    entry = {"kind": "new", "tag": "critical", "ids": [LATE, OTHER], "cves": [LATE, OTHER], "source": "s", "kev": True}
    entry |= {"levels": {LATE: "critical", OTHER: "warning"}, "title": "t", "link": "", "queued_at": NOW, "body": "b"}
    prepare(tmp_path, pending=[entry])
    clock = Clock()
    net = Listed(clock, **{LATE: 0})
    cfg = config(tmp_path, ids=("a",))
    assert run(cfg, net, clock) == run(cfg, net, clock) == 0
    assert [post["kind"] for post in net.posts] == ["new"]


def test_a_catalogue_without_days_sends_nothing_and_an_unreadable_one_uses_the_days_it_cached(tmp_path):
    from advisory_radar.kev import KEV_CACHE_SCHEMA

    prepare(tmp_path, **on_record(200))
    cache = tmp_path / "kev.json"
    old = {"schema": KEV_CACHE_SCHEMA, "etag": "e0", "last_modified": "", "cves": [LATE]}
    save_state(cache, old)
    clock = Clock()
    net = Listed(clock)
    net.kev_status = 500
    cfg = config(tmp_path, ids=("a",))
    assert run(cfg, net, clock) == 0
    assert net.posts == [] and LATE in stored(tmp_path)["seen"], "no day is known: nothing sent, nothing removed"
    cache.unlink()
    assert run(cfg, net, clock) == 0
    assert net.posts == [] and LATE in stored(tmp_path)["seen"]
    save_state(cache, {**old, "added": {LATE: time.strftime("%Y-%m-%d", time.gmtime(NOW))}})
    assert run(cfg, net, clock) == 0
    assert net.told() == [LATE], "a cached hit is positive evidence although the catalogue could not be read"


@pytest.mark.parametrize("quiet", [None, "00:00-00:00"])
def test_messages_that_name_a_kev_cve_are_sent_first_and_take_no_critical_out_of_the_window(quiet):
    """Both delivery loops: message by message, and the grouped one that quiet hours select."""
    from advisory_radar.delivery import parse_quiet_hours

    def queued(cve: str, tag: str) -> dict:
        entry = {"kind": "new", "tag": tag, "title": cve, "body": "b", "ids": [cve], "cves": [cve], "source": "s"}
        return {**entry, "link": "", "levels": {cve: tag}, "queued_at": NOW}

    class Channel:
        id = "ops"

        def __init__(self) -> None:
            self.sent: list[str] = []

        def send(self, entry, http) -> int:
            self.sent.append(entry["title"])
            return 200

    listed = {"CVE-2099-3009", "CVE-2099-3001"}
    for criticals, expected in (
        (2, ["CVE-2099-3001", "CVE-2099-3009", "CVE-2099-3000", "CVE-2099-4000", "CVE-2099-4001"]),
        (6, ["CVE-2099-3001", "CVE-2099-3000", "CVE-2099-3002", "CVE-2099-3003", "CVE-2099-3004"]),
    ):
        state = core.new_state()
        state["pending"] = [queued(f"CVE-2099-400{n}", "warning") for n in range(5)]
        state["pending"] += [queued(f"CVE-2099-300{n}", "critical") for n in range(criticals)]
        state["pending"].append(queued("CVE-2099-3009", "warning"))
        channel = Channel()
        window = None if quiet is None else parse_quiet_hours(quiet)
        assert core.deliver(state, [channel], None, NOW, quiet_hours=window, kev=listed)
        assert channel.sent == expected


def test_the_coverage_is_on_the_dashboard_and_in_the_metrics_after_a_restart(tmp_path):
    delivered_advisories(tmp_path)
    state = stored(tmp_path)
    client, token, runtime = make_app_client(tmp_path, clock=NOW + 7200)
    save_state(runtime.cfg.state_path, state)
    signed_in(client, token)
    page = client.get("/").text
    assert "20 measured · 0 deferred · 0 failed · 27 KEV-only" in page
    assert "Oldest outstanding enrichment" in page and "2h" in page
    assert "30 days" in page and "14 days" in page, "the window policy is stated where the counts are"
    metrics = client.get("/metrics").text
    for state_name, count in (("measured", 20), ("kev_only", 27), ("deferred", 0), ("failed", 0)):
        assert f'advisory_radar_enrichment_cves{{state="{state_name}"}} {count}' in metrics
    assert "advisory_radar_enrichment_oldest_age_seconds 7200" in metrics


def test_the_metrics_report_no_wait_when_nothing_is_outstanding(tmp_path):
    client, token, _ = make_app_client(tmp_path, clock=NOW + 60)
    signed_in(client, token)
    metrics = client.get("/metrics").text
    assert 'advisory_radar_enrichment_cves{state="kev_only"} 0' in metrics
    assert "advisory_radar_enrichment_oldest_age_seconds 0" in metrics
    assert "none outstanding" in client.get("/").text


def test_the_docs_describe_the_drain_the_window_and_the_gauges():
    docs = Path(__file__).parent.parent / "docs"
    configuration = (docs / "configuration.md").read_text()
    deployment = (docs / "deployment.md").read_text()
    assert "## Capped CVEs" in configuration
    for phrase in ("30 days", "14 days", "one source in turn", "KEV"):
        assert phrase in configuration
    for name in ("advisory_radar_enrichment_cves", "advisory_radar_enrichment_oldest_age_seconds"):
        assert name in deployment


# ---------------------------------------------------------------------------
# A CVE without a score is measured again sooner while it is new, and what a lookup found stays for the pages


def bare_net(clock: Clock) -> Bare:
    net = Bare(clock)
    net.bare = True
    return net


def test_an_unscored_cve_is_measured_every_two_hours_for_three_days_then_daily(tmp_path):
    fresh, old = "CVE-2099-0001", "CVE-2099-0002"
    prepare(
        tmp_path,
        watch={
            fresh: aged(0),
            old: aged(3, last_eval=NOW),
        },
    )
    clock = Clock()
    net = bare_net(clock)
    cfg = config(tmp_path, ids=("a",))
    asked = {}
    for quarter in range(4 * 24 * 4 + 1):  # four days of passes, one every 15 minutes
        clock.now = NOW + quarter * 900
        start = len(net.calls)
        assert run(cfg, net, clock) == 0
        for cve in looked_up(net, start):
            asked.setdefault(cve, []).append(quarter / 4)
    hours = asked[fresh]
    assert hours[0] == 2 and {b - a for a, b in zip(hours, hours[1:], strict=False) if b < 72} == {2}
    assert [hour for hour in hours if hour >= 72] == [94], (
        "after three days it waits a day from its last lookup at 70 h"
    )
    assert asked[old] == [24, 48, 72, 96]


def test_a_cve_that_gets_a_score_goes_to_the_daily_clock(tmp_path):
    cve = "CVE-2099-0001"
    prepare(tmp_path, watch={cve: aged(0)})
    clock = Clock()
    net = bare_net(clock)
    cfg = config(tmp_path, ids=("a",))
    clock.advance(2 * 3600)
    assert run(cfg, net, clock) == 0
    net.bare = False
    clock.advance(2 * 3600)
    assert run(cfg, net, clock) == 0
    state = stored(tmp_path)
    assert state["cache"][cve]["cvss"] == 7.5
    assert state["watch"][cve]["cvss"] is None, "what the message was sent with is not rewritten"
    start = len(net.calls)
    clock.advance(DAY - 60)
    assert run(cfg, net, clock) == 0
    assert looked_up(net, start) == []
    clock.advance(60)
    assert run(cfg, net, clock) == 0
    assert looked_up(net, start) == [cve]


def test_a_backlog_of_unscored_cves_starves_neither_due_ones_nor_the_drain_nor_new_items(tmp_path):
    unscored = {f"CVE-2099-{1000 + n}": aged(1, last_eval=NOW - 3 * 3600) for n in range(40)}
    due = {f"CVE-2099-{2000 + n}": aged(5, cvss=7.5, last_eval=NOW - 2 * DAY) for n in range(3)}
    waiting = {f"CVE-2099-{3000 + n}": aged(1, kev_only=True, last_eval=NOW) for n in range(2)}
    prepare(tmp_path, watch={**unscored, **due, **waiting}, seeded={"a": True})
    clock = Clock()
    net = bare_net(clock)
    net.feeds["https://a.example.com/feed"] = advisory("fresh", ["CVE-2099-5001"], hours=1)
    assert run(config(tmp_path, ids=("a",)), net, clock) == 0
    asked = looked_up(net)
    assert set(asked[:3]) == set(due) and set(asked[3:5]) == set(waiting), "due CVEs and the drain go first"
    assert asked[5] == "CVE-2099-5001", "then the new item"
    left = core.MAX_NVD_CALLS - len(due) - len(waiting) - 1
    assert len(asked) == 6 + left and set(asked[6:]) <= set(unscored), "the rest gets what is left of NVD"
    assert "CVE-2099-5001" in stored(tmp_path)["cache"], "NVD was left for the new item, which was measured in full"
    # The whole backlog has its turn: the longest unasked goes first, and no CVE is asked twice before the others.
    start = len(net.calls)
    for _ in range(8):
        clock.advance(60)
        assert run(config(tmp_path, ids=("a",)), net, clock) == 0
    later = [cve for cve in looked_up(net, start) if cve in unscored]
    assert len(later) == len(set(later)) == 40 - left and not set(later) & set(asked)


@pytest.mark.parametrize(("due", "news"), [(7, [1, 1]), (0, [10])])
def test_the_extra_lookups_never_take_the_nvd_request_that_shows_a_new_item_is_low(tmp_path, due, news):
    watch = {f"CVE-2099-{1000 + n}": aged(1, last_eval=NOW - 3 * 3600) for n in range(5)}
    watch |= {f"CVE-2099-{2000 + n}": aged(1) for n in range(due)}
    prepare(tmp_path, watch=watch, seeded={"a": True})
    clock = Clock()
    net = LowInNvd(clock)
    names = [[f"CVE-2099-{5000 + 100 * i + n}" for n in range(count)] for i, count in enumerate(news)]
    net.low = {cve for cves in names for cve in cves}
    net.feeds["https://a.example.com/feed"] = rss(*((f"g{i}", cves, 1) for i, cves in enumerate(names)))
    assert run(config(tmp_path, ids=("a",)), net, clock) == 0
    assert net.posts == []
    assert {stored(tmp_path)["seen"][cve]["outcome"] for cve in net.low} == {"suppressed"}


@pytest.mark.parametrize("accepted", [[], ["other"]])
def test_a_dropped_escalation_of_an_unscored_cve_comes_back_after_a_day_not_after_two_hours(tmp_path, accepted):
    cve = "CVE-2099-0001"
    dropped = {"at": NOW - 3600, "outcome": "dropped", "kind": "escalation", "cves": [cve], "ids": [cve]}
    dropped["delivered_to"] = accepted
    prepare(tmp_path, watch={cve: aged(1, last_eval=NOW - 2 * 3600)}, deliveries={"d1": dropped})
    clock = Clock()
    net = LowInNvd(clock)
    net.active.add(cve)
    cfg = config(tmp_path, ids=("a",))
    sent = []
    for quarter in range(24 * 4):
        clock.now = NOW + quarter * 900
        assert run(cfg, net, clock) == 0
        sent += [quarter / 4] * (len(net.posts) - len(sent))
    assert sent == [22], "a day after its last lookup, as in the daily re-evaluation"


def test_a_slow_provider_of_the_extra_lookups_does_not_hold_the_queued_messages(tmp_path):
    prepare(
        tmp_path,
        watch={f"CVE-2099-{1000 + n}": aged(1, last_eval=NOW - 3 * 3600) for n in range(5)},
        seeded={"a": True},
    )
    clock = Clock()
    net = LowInNvd(clock)
    net.cost["CVE-2099-10"] = 100
    net.feeds["https://a.example.com/feed"] = advisory("fresh", ["CVE-2099-5001"], hours=1)
    assert run(config(tmp_path, ids=("a",)), net, clock) == 0
    assert len(net.posts) == 1 and clock.now - NOW <= 75, "a tenth of the ten minutes, not all of them"


def test_a_slow_epss_takes_the_share_of_the_extra_lookups_once_not_in_every_pass(tmp_path):
    cves = [f"CVE-2099-{1000 + n}" for n in range(3)]
    prepare(tmp_path, watch={cve: aged(1, last_eval=NOW - 3 * 3600) for cve in cves}, seeded={"a": True})
    clock = Clock()
    net = bare_net(clock)
    net.cost[core.EPSS_URL] = 200
    cfg = config(tmp_path, ids=("a",))
    for _ in range(3):
        assert run(cfg, net, clock) == 0
        clock.advance(900)
    assert sum(url.startswith(core.EPSS_URL) for url in net.calls) == 1 and looked_up(net) == []


def test_a_failed_lookup_keeps_the_older_evidence_and_its_time(tmp_path):
    cve = "CVE-2099-0001"
    prepare(tmp_path, watch={cve: aged(1, cvss=7.5)})
    clock = Clock()
    net = Scored(clock)
    cfg = config(tmp_path, ids=("a",))
    assert run(cfg, net, clock) == 0
    before = stored(tmp_path)["cache"][cve]
    assert before["evidence"]["cvss"] == [["CNA", "3.1", 7.5, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N"]]
    net.down.add(cve)
    clock.advance(DAY)
    assert run(cfg, net, clock) == 0
    clock.advance(DAY - 60)
    start = len(net.calls)
    assert run(cfg, net, clock) == 0
    state = stored(tmp_path)
    assert state["watch"][cve]["enrich"]["state"] == enrichment.FAILED
    assert state["cache"][cve] == before, "past its 24 hours it is kept to show, with the time it was read"
    assert looked_up(net, start) == [], "and its score still counts as known"
    clock.advance(15 * DAY)
    assert run(cfg, net, clock) == 0 and run(cfg, net, clock) == 0
    clock.advance(31 * DAY)
    assert run(cfg, net, clock) == 0
    assert cve not in stored(tmp_path)["cache"], "it leaves with the watch entry"


def test_a_cache_entry_of_the_previous_release_is_used_until_its_ordinary_clock(tmp_path):
    cve = "CVE-2099-0001"
    legacy = {"at": NOW - 3600, "cvss": 7.5, "ssvc": None, "epss": 0.1, "percentile": 0.5, "remote_unauth": False}
    prepare(tmp_path, watch={cve: aged(1, last_eval=NOW - 3 * 3600)}, cache={cve: legacy})
    clock = Clock()
    net = Scored(clock)
    cfg = config(tmp_path, ids=("a",))
    assert run(cfg, net, clock) == 0
    assert looked_up(net) == [] and stored(tmp_path)["cache"][cve] == legacy
    clock.advance(21 * 3600)
    assert run(cfg, net, clock) == 0
    assert looked_up(net) == [cve] and stored(tmp_path)["cache"][cve]["evidence"]["cvss"]


class Catalogue(Listed):
    """``Listed`` whose catalogue is a mutable list of whole rows, with the validator a real server sends."""

    def __init__(self, clock: Clock) -> None:
        super().__init__(clock)
        self.rows = [kev_row("CVE-2020-0001", 900)]
        self.solicited: list[bool] = []

    def __call__(self, method, url, headers, body):
        if url != core.KEV_URL:
            return super().__call__(method, url, headers, body)
        payload = json.dumps({"vulnerabilities": self.rows}).encode()
        etag = str(hash(payload))
        self.solicited.append("If-None-Match" in headers)
        if self.kev_status == 200 and headers.get("If-None-Match") == etag:
            return 304, {}, b""
        return self.kev_status, {"ETag": etag}, payload

    def kinds(self) -> list[tuple[str, str, list[str]]]:
        return [(post["kind"], post["tag"], post["ids"]) for post in self.posts]


def kev_row(cve: str, age: int, product: str = "Widget", **fields: object) -> dict:
    """A synthetic catalogue row added ``age`` days before NOW."""
    return {
        "cveID": cve,
        "dateAdded": time.strftime("%Y-%m-%d", time.gmtime(NOW - age * DAY)),
        "vendorProject": "Acme",
        "product": product,
        "vulnerabilityName": f"Acme {product} Injection Vulnerability",
        "shortDescription": f"Acme {product} has a flaw.",
        "requiredAction": "Apply the update.",
        **fields,
    }


def products(tmp_path: Path, *names: str, excluded: tuple[str, ...] = ()) -> None:
    """The watchlist: one product per name, and the packaged ``*`` Debian pattern, which is no product."""
    rows = [{"id": name.lower(), "aliases": [name], "domains": []} for name in names]
    document = {
        "schema": "security-watchlist.v1",
        "debian_source_packages": ["*"],
        "excluded_products": list(excluded),
        "products": rows,
    }
    (tmp_path / "watchlist.json").write_text(json.dumps(document))


def kev_setup(tmp_path: Path, *names: str, feeds: tuple[str, ...] = (), first: bool = True, **state):
    """(cfg, net, clock) of an installation with a ``kev`` source, after its first pass unless ``first`` is false."""
    prepare(tmp_path, seeded=dict.fromkeys(feeds, True), **state)
    products(tmp_path, *names)
    config(tmp_path, ids=feeds or ("a",))
    path = tmp_path / "config.yml"
    text = path.read_text()
    if not feeds:
        text = text.replace("  - id: a\n    type: rss\n    url: https://a.example.com/feed\n", "")
    path.write_text(text.replace("sources:\n", "sources:\n  - id: cisa\n    type: kev\n", 1))
    cfg = load_config(path, {})
    clock = Clock()
    net = Catalogue(clock)
    if first:
        assert run(cfg, net, clock) == 0
        assert net.posts == []
    return cfg, net, clock


def test_a_new_kev_row_of_a_listed_product_is_one_critical_message(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    net.rows += [kev_row(LATE, 0), kev_row("CVE-2099-1002", 0, "Gadget")]
    for _ in range(4):
        assert run(cfg, net, clock) == 0
        clock.advance(DAY)
    assert net.kinds() == [("new", "critical", [LATE])], "the other row names no listed product"
    [post] = net.posts
    assert post["title"] == "EXPLOITED: widget - impact not known yet"
    assert f"<https://www.cve.org/CVERecord?id={LATE}>" in post["body"], "the link passes the message guard"
    [event] = stored(tmp_path)["deliveries"].values()
    assert (event["source_id"], event["products"]) == ("cisa", ["widget"])
    assert len(net.solicited) == 5, "one catalogue request per pass"
    assert "CVE-2099-1002" not in stored(tmp_path)["seen"], "a row out of scope claims nothing"


@pytest.mark.parametrize(
    ("name", "impact"),
    [
        ("Acme Widget Remote Code Execution Vulnerability", "remote code execution, no login needed"),
        ("Acme Widget Authentication Bypass Vulnerability", "login bypass"),
        ("Acme Widget Arbitrary Code Execution Vulnerability", "remote code execution, no login needed"),
    ],
)
def test_the_message_about_a_kev_row_says_what_its_name_says(tmp_path, name, impact):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    action = "Apply mitigations per vendor instructions or discontinue use if mitigations are unavailable."
    net.rows.append(kev_row(LATE, 0, vulnerabilityName=name, requiredAction=action))
    net.critical.add(LATE)
    for _ in range(2):
        assert run(cfg, net, clock) == 0
        clock.advance(DAY)
    assert [post["title"] for post in net.posts] == [f"EXPLOITED: widget - {impact}"]


def test_only_the_names_of_a_kev_row_match_a_product(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "PHP", "KEV", "CISA")
    text = "A flaw in a PHP application."
    net.rows += [kev_row(LATE, 0, "Webmail", shortDescription=text, requiredAction=text)]
    assert run(cfg, net, clock) == 0
    assert net.posts == []
    # The same holds for an excluded product, and for the products a message is routed by.
    products(tmp_path, "Webmail", "PHP", excluded=("php",))
    net.rows += [kev_row("CVE-2099-1002", 0, "Webmail", shortDescription=text)]
    assert run(cfg, net, clock) == 0
    assert [event["products"] for event in stored(tmp_path)["deliveries"].values()] == [["webmail"]]


def test_the_first_kev_read_sends_nothing_and_hides_no_vendor_advisory(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget", feeds=("a",), first=False)
    net.rows += [kev_row(LATE, 0), kev_row("CVE-2099-1002", 20)]
    assert run(cfg, net, clock) == 0
    assert net.posts == [] and stored(tmp_path)["seen"] == {}
    net.feeds["https://a.example.com/feed"] = advisory("widget", [LATE])
    assert run(cfg, net, clock) == 0
    assert net.kinds() == [("new", "critical", [LATE])]


@pytest.mark.parametrize("record", [on_record(200), on_record(200, "backlog")])
def test_a_cve_on_record_gets_the_escalation_and_no_second_advisory(tmp_path, record):
    cfg, net, clock = kev_setup(tmp_path, "Widget", **record)
    net.rows.append(kev_row(LATE, 0))
    for _ in range(3):
        assert run(cfg, net, clock) == 0
        clock.advance(DAY)
    assert net.kinds() == [("escalation", "critical", [LATE])]


@pytest.mark.parametrize("interval", [0, 20 * DAY])
@pytest.mark.parametrize("seen_after", [True, False])
def test_new_kev_rows_on_record_are_spread_over_passes_without_losing_one(tmp_path, seen_after, interval):
    """``seen_after``: the CVEs went on record after ``dateAdded``, so only the source can offer them, and only once."""
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    cfg = replace(cfg, source_intervals={"cisa": interval} if interval else {})
    clock.advance(20 * DAY)
    state = stored(tmp_path)
    cves = [f"CVE-2099-{2000 + n}" for n in range(core.KEV_SWEEP_PER_PASS * 2 + 1)]
    at = int(clock.now) if seen_after else NOW - 200 * DAY
    state["seen"] = {cve: {"at": at, "outcome": "backlog"} for cve in cves}
    save_state(cfg.state_path, state)
    net.rows += [kev_row(cve, -15) for cve in cves]
    for expected in (3, 6, 7, 7):
        assert run(cfg, net, clock) == 0
        assert len(net.told()) == expected
    assert sorted(net.told()) == cves and len(net.posts) == len(cves)
    assert "carry" not in stored(tmp_path)


def test_a_carried_kev_row_that_a_feed_puts_on_record_as_history_is_still_reported(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget", feeds=("a",))
    cves = [f"CVE-2099-{2000 + n}" for n in range(core.DELIVERY_CAP + 2)]
    net.rows += [kev_row(cve, 2) for cve in cves]
    assert run(cfg, net, clock) == 0
    waiting = [cve for cve in cves if cve not in {post["ids"][0] for post in net.posts}]
    assert waiting, "more rows than one pass delivers"
    net.feeds["https://a.example.com/feed"] = advisory("widget", waiting, hours=24 * 60)
    state = stored(tmp_path)
    state["classify_turn"] = 0  # the feed goes first
    save_state(cfg.state_path, state)
    for _ in range(4):
        assert run(cfg, net, clock) == 0
    assert sorted(cve for post in net.posts for cve in post["ids"]) == cves


@pytest.mark.parametrize("turn", [0, 1])
def test_a_feed_item_and_a_kev_row_in_one_pass_are_one_message(tmp_path, turn):
    cfg, net, clock = kev_setup(tmp_path, "Widget", feeds=("a",))
    state = stored(tmp_path)
    state["classify_turn"] = turn  # whichever of the two the rotation would start with
    save_state(cfg.state_path, state)
    net.rows.append(kev_row(LATE, 0))
    net.feeds["https://a.example.com/feed"] = advisory("GHSA-aaaa-bbbb-cccc widget", [LATE])
    for _ in range(3):
        assert run(cfg, net, clock) == 0
    assert len(net.posts) == 1
    [event] = stored(tmp_path)["deliveries"].values()
    assert (event["kind"], event["tag"], event["source_id"]) == ("new", "critical", "a")


def test_a_vendor_advisory_after_the_kev_message_is_not_sent_again(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget", feeds=("a",))
    net.rows.append(kev_row(LATE, 0))
    assert run(cfg, net, clock) == 0
    net.feeds["https://a.example.com/feed"] = advisory("widget", [LATE])
    for _ in range(3):
        assert run(cfg, net, clock) == 0
        clock.advance(DAY)
    assert net.kinds() == [("new", "critical", [LATE])]


def test_a_backlog_record_of_the_same_pass_does_not_swallow_a_new_kev_row(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget", feeds=("a",))
    net.rows.append(kev_row(LATE, 2))  # listed two days after its dateAdded
    net.feeds["https://a.example.com/feed"] = advisory("widget", [LATE], hours=24 * 60)  # history at first sight
    for _ in range(3):
        assert run(cfg, net, clock) == 0
        clock.advance(DAY)
    assert net.kinds() == [("escalation", "critical", [LATE])]


@pytest.mark.parametrize("days", [9, 25])
def test_a_kev_row_added_while_no_pass_ran_is_reported_once(tmp_path, days):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    net.rows.append(kev_row(LATE, -1))  # the day after the last pass
    clock.advance(days * DAY)
    for _ in range(3):
        assert run(cfg, net, clock) == 0
        clock.advance(DAY)
    assert net.kinds() == [("new", "critical", [LATE])]
    assert len(stored(tmp_path)["kev"]["cisa"]["known"]) == 0, "the cursor holds the rows of the last week only"


def test_a_kev_source_enabled_again_reports_what_it_missed(tmp_path):
    """Its health record is gone by then, so the age rule alone would call the row history and claim its id."""
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    net.rows.append(kev_row(LATE, -1))
    clock.advance(12 * DAY)
    assert run(replace(cfg, sources=()), net, clock) == 0
    assert net.posts == [] and "cisa" not in stored(tmp_path)["source_health"]
    assert run(cfg, net, clock) == 0
    assert net.kinds() == [("new", "critical", [LATE])]


def test_a_gap_longer_than_thirty_days_says_that_rows_were_skipped(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    net.rows += [kev_row(LATE, -1), kev_row("CVE-2099-1002", -39)]
    clock.advance(40 * DAY)
    assert run(cfg, net, clock) == 1
    assert "not read for 40 days" in stored(tmp_path)["source_health"]["cisa"]["error"]
    assert run(cfg, net, clock) == 0
    assert net.kinds() == [("new", "critical", ["CVE-2099-1002"])]


def test_a_kev_source_without_products_is_off_and_says_so(tmp_path, capsys):
    cfg, net, clock = kev_setup(tmp_path, first=False)
    net.rows.append(kev_row(LATE, 0))
    assert run(cfg, net, clock) == 0, "a source that is off is no failed pass"
    state = stored(tmp_path)
    health = state["source_health"]["cisa"]
    assert health["off"] is True and "watchlist has no products" in health["error"] and health["ok_at"] == 0
    assert net.posts == [] and "kev" not in state
    assert "rows" not in json.loads((tmp_path / "kev.json").read_text()), "the cache does not grow for it"

    calls = len(net.calls) + len(net.solicited)
    assert cli.main(["--config", str(tmp_path / "config.yml"), "sources", "test", "cisa"], env={}, http=net) == 1
    assert "off: the watchlist has no products" in capsys.readouterr().out
    assert len(net.calls) + len(net.solicited) == calls, "it fetches nothing"

    token = "secret-token-0123456789abcdef"
    client = TestClient(create_app(cfg, {"ADVISORY_RADAR_AUTH_TOKEN": token}, clock=clock))
    signed_in(client, token)
    page = client.get("/sources?state=off").text
    assert "<b>cisa</b>" in page and "off: the watchlist has no products" in page
    assert "<b>cisa</b>" not in client.get("/sources?state=unhealthy").text
    assert 'source_up{source="cisa"}' not in client.get("/metrics").text

    products(tmp_path, "Widget")
    assert run(cfg, net, clock) == 0
    assert net.posts == [], "the first read with products is a first read"
    assert "off" not in stored(tmp_path)["source_health"]["cisa"]


def test_a_kev_source_turns_off_and_on_before_its_interval_ends(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    cfg = replace(cfg, source_intervals={"cisa": 30 * DAY})
    products(tmp_path)
    net.rows.append(kev_row(LATE, 0))
    assert run(cfg, net, clock) == 0
    assert stored(tmp_path)["source_health"]["cisa"]["off"] is True
    products(tmp_path, "Widget")
    for _ in range(2):
        assert run(cfg, net, clock) == 0
        assert net.posts == [], "the first read with products is a first read"
        assert "off" not in stored(tmp_path)["source_health"]["cisa"]
    net.rows.append(kev_row("CVE-2099-1002", 0))
    clock.advance(30 * DAY)
    assert run(cfg, net, clock) == 0
    assert net.kinds() == [("new", "critical", ["CVE-2099-1002"])]


@pytest.mark.parametrize("interval", [0, 30 * DAY], ids=["read", "not due"])
def test_a_waiting_row_of_a_kev_source_that_is_turned_off_is_not_reported(tmp_path, interval):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    net.rows += [kev_row(f"CVE-2099-{2000 + n}", 0) for n in range(core.DELIVERY_CAP + 3)]
    assert run(cfg, net, clock) == 0
    sent = len(net.posts)
    assert stored(tmp_path)["carry"]["cisa"], "more new rows than one pass reports"
    products(tmp_path)
    cfg = replace(cfg, source_intervals={"cisa": interval} if interval else {})
    for _ in range(2):
        assert run(cfg, net, clock) == 0
    assert len(net.posts) == sent
    assert "carry" not in stored(tmp_path)


@pytest.mark.parametrize("cached", [True, False])
def test_an_unreadable_catalogue_fails_the_source_and_loses_nothing(tmp_path, cached):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    before = stored(tmp_path)["kev"]
    if not cached:
        (tmp_path / "kev.json").unlink()
    net.rows.append(kev_row(LATE, 0))
    net.kev_status = 503
    assert run(cfg, net, clock) == 1
    state = stored(tmp_path)
    assert state["source_health"]["cisa"]["ok"] is False
    assert "KEV catalogue could not be read" in state["source_health"]["cisa"]["error"]
    assert state["kev"] == before and net.posts == []
    net.kev_status = 200
    clock.advance(DAY)
    assert run(cfg, net, clock) == 0
    assert net.kinds() == [("new", "critical", [LATE])]


def test_a_product_added_later_does_not_replay_kev_rows(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    net.rows.append(kev_row(LATE, 0, "Gadget"))
    assert run(cfg, net, clock) == 0
    products(tmp_path, "Widget", "Gadget")
    net.rows.append(kev_row("CVE-2099-1002", 0, "Gadget"))
    assert run(cfg, net, clock) == 0
    assert net.kinds() == [("new", "critical", ["CVE-2099-1002"])]


def test_a_kev_row_waits_in_the_cache_for_a_source_that_was_not_due(tmp_path):
    """The catalogue answers 304 when the source is read, so the row has to come from ``kev.json``."""
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    cfg = replace(cfg, source_intervals={"cisa": DAY})
    net.rows.append(kev_row(LATE, 0))
    clock.advance(3600)
    assert run(cfg, net, clock) == 0
    assert net.posts == [], "not due yet"
    clock.advance(DAY)
    assert run(cfg, net, clock) == 0
    assert net.solicited[-1] is True
    assert net.kinds() == [("new", "critical", [LATE])]


def test_an_unreadable_catalogue_fails_a_kev_source_that_is_not_due(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    cfg = replace(cfg, source_intervals={"cisa": 7 * DAY})
    net.rows.append(kev_row(LATE, 0))
    net.kev_status = 503
    clock.advance(3600)
    assert run(cfg, net, clock) == 1
    health = stored(tmp_path)["source_health"]["cisa"]
    assert health["ok"] is False and "KEV catalogue could not be read" in health["error"]
    net.kev_status = 200
    clock.advance(3600)
    assert run(cfg, net, clock) == 0, "read on the next pass, not after the interval"
    assert net.kinds() == [("new", "critical", [LATE])]


def test_a_kev_cache_an_earlier_release_wrote_is_fetched_whole_for_the_source(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    net.rows.append(kev_row(LATE, 0))
    without = replace(cfg, sources=())
    assert run(without, net, clock) == 0  # the new catalogue is cached without rows, as an earlier release does
    assert "rows" not in json.loads((tmp_path / "kev.json").read_text())
    assert run(cfg, net, clock) == 0
    assert net.solicited[-1] is False
    assert net.kinds() == [("new", "critical", [LATE])]


def test_a_kev_row_without_its_names_is_a_problem_until_it_has_them(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    net.rows.append(kev_row(LATE, 0, vendorProject="", product=None, vulnerabilityName=""))
    assert run(cfg, net, clock) == 1
    assert LATE in stored(tmp_path)["source_health"]["cisa"]["error"]
    net.rows[-1] = kev_row(LATE, 0)
    assert run(cfg, net, clock) == 0
    assert net.kinds() == [("new", "critical", [LATE])]


def test_a_row_without_its_names_at_the_first_kev_read_is_a_problem_and_never_a_backlog(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget", first=False)
    cves = [LATE, "CVE-2099-1002"]
    net.rows += [kev_row(cve, 0, vendorProject="", product="", vulnerabilityName="") for cve in cves]
    for _ in range(2):
        assert run(cfg, net, clock) == 1, "red for as long as the row cannot be judged, not in one pass only"
        error = stored(tmp_path)["source_health"]["cisa"]["error"]
        assert all(cve in error for cve in cves)
        clock.advance(DAY)
    net.rows[1:] = [kev_row(cve, 0) for cve in cves]
    for _ in range(2):
        assert run(cfg, net, clock) == 0
    assert net.posts == [], "with its names the first read would have sent nothing for it"


@pytest.mark.parametrize(("enabled", "exploited", "sent"), [(True, False, 0), (True, True, 1), (False, False, 1)])
def test_a_kev_row_is_left_to_the_adobe_pass_only_while_that_owes_a_message(
    tmp_path, monkeypatch, enabled, exploited, sent
):
    """A bulletin already reported as exploited, for another of its CVEs, gets no second follow-up."""
    record = {"cves": ["CVE-2099-1002", LATE], "at": NOW - DAY, "exploited": exploited}
    adobe = {"window": ["APSB99-01"], "seen": {"APSB99-01": record}}
    cfg, net, clock = kev_setup(tmp_path, "Widget", adobe=adobe)
    monkeypatch.setattr(core, "adobe_pass", lambda *args, **kwargs: True)
    net.rows.append(kev_row(LATE, 0))
    assert run(replace(cfg, adobe_commerce=enabled), net, clock) == 0
    assert len(net.posts) == sent


class Bulletins:
    """``net`` with an Adobe Commerce list that holds the given bulletins (id -> CVEs), or fails while it is None."""

    def __init__(self, net: Catalogue, **listed: list[str]) -> None:
        self.net = net
        self.listed: dict[str, list[str]] | None = {name.replace("_", "-"): cves for name, cves in listed.items()}

    def __call__(self, method, url, headers, body):
        if url != adobe.CAAS_URL:
            return self.net(method, url, headers, body)
        if self.listed is None:
            return 503, {}, b""
        cards = [
            {
                "contentArea": {
                    "detailText": adobe.COMMERCE_MNEMONIC,
                    "title": name,
                    "url": f"https://a.example/{name}",
                },
                "search": {"search": " ".join(cves)},
            }
            for name, cves in self.listed.items()
        ]
        return 200, {}, json.dumps({"cards": cards}).encode()


def adobe_setup(tmp_path: Path):
    """A ``kev`` source and the Adobe Commerce pass, with LATE in a bulletin on record as not exploited."""
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    cfg = replace(cfg, adobe_commerce=True)
    http = Bulletins(net, APSB99_01=[LATE, "CVE-2099-1002"], APSB99_02=["CVE-2099-1003"])
    assert run(cfg, http, clock) == 0
    return cfg, net, http, clock


@pytest.mark.parametrize("days", [1, 12])
def test_a_kev_row_whose_adobe_follow_up_never_came_is_reported_by_the_source(tmp_path, days):
    cfg, net, http, clock = adobe_setup(tmp_path)
    listed, http.listed = http.listed, None
    net.rows.append(kev_row(LATE, 0))
    for _ in range(days):
        assert run(cfg, http, clock) == 1, "the Adobe list cannot be read"
        clock.advance(DAY)
    assert net.posts == []
    http.listed = {"APSB99-02": listed["APSB99-02"]}  # the bulletin left the list before a follow-up was queued
    for _ in range(3):
        assert run(cfg, http, clock) == 0
        clock.advance(DAY)
    assert net.kinds() == [("new", "critical", [LATE])]
    assert "covered" not in stored(tmp_path)["kev"]["cisa"]


@pytest.mark.parametrize("answer", [None, {}, {"APSB99-07": ["CVE-2099-1007"]}], ids=["down", "empty", "foreign"])
def test_a_kev_row_held_for_a_bulletin_list_that_stays_refused_is_reported_in_time(tmp_path, answer):
    cfg, net, http, clock = adobe_setup(tmp_path)
    http.listed = answer
    net.rows.append(kev_row(LATE, 0))
    for _ in range(5):
        assert run(cfg, http, clock) == 1
        assert net.posts == []
        clock.advance(5 * DAY)
    for _ in range(3):
        run(cfg, http, clock)
        clock.advance(DAY)
    assert net.kinds() == [("new", "critical", [LATE])]


def test_a_kev_row_held_when_the_adobe_pass_is_switched_off_is_reported(tmp_path):
    cfg, net, http, clock = adobe_setup(tmp_path)
    http.listed = None
    net.rows.append(kev_row(LATE, 0))
    assert run(cfg, http, clock) == 1
    for _ in range(3):
        assert run(replace(cfg, adobe_commerce=False), http, clock) == 0
    assert net.kinds() == [("new", "critical", [LATE])]
    http.listed = {"APSB99-01": [LATE, "CVE-2099-1002"]}
    for _ in range(2):
        assert run(cfg, http, clock) == 0
        assert len(net.posts) == 1, "the pass is on again and does not repeat what the source reported"
    assert stored(tmp_path)["adobe"]["seen"]["APSB99-01"]["kev_told"] == [LATE], "outlives the delivery event"
    net.rows.append(kev_row("CVE-2099-1002", 0))
    for _ in range(2):
        assert run(cfg, http, clock) == 0
    [_, follow_up] = net.posts
    assert "CVE-2099-1002" in follow_up["body"], "the bulletin still gets its follow-up for another CVE"
    assert LATE not in follow_up["body"], "and that names only what is new"


@pytest.mark.parametrize("first_message", [False, True], ids=["follow-up", "first message"])
def test_the_sweep_does_not_repeat_what_a_bulletin_reported(tmp_path, first_message):
    """More additions than one pass sweeps, and the last of them is also in a bulletin."""
    cfg, net, http, clock = adobe_setup(tmp_path)
    others = [f"CVE-2099-{3000 + n}" for n in range(core.KEV_SWEEP_PER_PASS)]
    state = stored(tmp_path)
    state["seen"] |= {cve: {"at": NOW - 200 * DAY, "outcome": "backlog"} for cve in (LATE, *others)}
    if first_message:
        del state["adobe"]["seen"]["APSB99-01"]
        state["adobe"]["retry"] = {"APSB99-01": NOW - DAY}  # its page stays unread, so it is sent without details
    (tmp_path / "state.json").write_text(json.dumps(state))
    net.rows += [*(kev_row(cve, 2) for cve in others), kev_row(LATE, 1)]
    for _ in range(3):
        assert run(cfg, http, clock) == 0
    kinds = [post["kind"] for post in net.posts]
    assert sorted(kinds) == sorted(["adobe" if first_message else "adobe-kev", *["escalation"] * len(others)])


@pytest.mark.parametrize("outcome", ["delivered", "dropped"])
def test_a_bulletin_does_not_repeat_the_kev_report_of_an_earlier_release(tmp_path, outcome):
    """The message named two CVEs: one as critical, which was the addition, and one as a warning, which was not."""
    cfg, net, http, clock = adobe_setup(tmp_path)
    state = stored(tmp_path)
    event = {"kind": "new", "tag": "critical", "cves": [LATE, OTHER], "levels": {LATE: "critical", OTHER: "warning"}}
    event |= {"ids": [LATE, OTHER], "source": "s", "title": "t", "link": "", "queued_at": NOW, "at": NOW}
    state["deliveries"] = {"d1": event | {"outcome": outcome}}
    state["seen"] |= {cve: {"at": NOW, "outcome": outcome, "delivery": "d1"} for cve in (LATE, OTHER)}
    (tmp_path / "state.json").write_text(json.dumps(state))
    http.listed = {"APSB99-01": [LATE], "APSB99-02": ["CVE-2099-1003", OTHER]}
    net.rows += [kev_row(LATE, 0), kev_row("CVE-2099-1003", 0)]
    for _ in range(2):
        assert run(cfg, http, clock) == 0
    [follow_up] = net.posts
    assert (follow_up["kind"], follow_up["ids"]) == ("adobe-kev", ["APSB99-02"]), "only what was not reported"


def test_a_cve_of_two_bulletins_is_reported_once(tmp_path):
    cfg, net, http, clock = adobe_setup(tmp_path)
    http.listed["APSB99-02"].append(LATE)
    net.rows.append(kev_row(LATE, 0))
    for _ in range(2):
        assert run(cfg, http, clock) == 0
        assert [post["kind"] for post in net.posts] == ["adobe-kev"]


def test_no_late_addition_is_queued_while_nothing_is_delivered(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    cves = [f"CVE-2099-{2000 + n}" for n in range(core.MAX_PARKED + 5)]
    state = stored(tmp_path)
    state["seen"] = {cve: {"at": NOW - DAY, "outcome": "backlog"} for cve in cves}
    added = dict.fromkeys(cves, NOW // DAY)
    for _ in range(core.MAX_PARKED):
        waiting = core.sweep_kev(state, added, NOW, thresholds=cfg.thresholds)
    assert len(state["pending"]) == core.MAX_PARKED and len(waiting) == 5
    del state["pending"][:2]
    assert len(core.sweep_kev(state, added, NOW, thresholds=cfg.thresholds)) == 5, "two of the seven owed fit"


@pytest.mark.parametrize("on_record", [False, True])
def test_a_kev_row_that_waited_long_for_room_is_still_reported(tmp_path, on_record):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    state = stored(tmp_path)
    if on_record:
        state["seen"][LATE] = {"at": NOW + DAY, "outcome": "backlog"}
    net.rows.append(kev_row(LATE, 0))
    source = core.item_to_state(KevSource._item(LATE, NOW // DAY, net.rows[-1]))
    state["carry"] = {"cisa": [source]}
    save_state(cfg.state_path, state)
    clock.advance(40 * DAY)
    for _ in range(2):
        run(cfg, net, clock)
    assert net.kinds() == [("escalation" if on_record else "new", "critical", [LATE])]


@pytest.mark.parametrize("days", [0, 1, 12])
def test_a_kev_row_the_adobe_follow_up_reported_is_not_sent_again(tmp_path, days):
    cfg, net, http, clock = adobe_setup(tmp_path)
    listed, http.listed = http.listed, None
    net.rows.append(kev_row(LATE, 0))
    for _ in range(days):
        assert run(cfg, http, clock) == 1
        clock.advance(DAY)
    http.listed = listed
    assert run(cfg, http, clock) == 0
    http.listed = {"APSB99-02": listed["APSB99-02"]}
    for _ in range(3):
        assert run(cfg, http, clock) == 0
        clock.advance(DAY)
    assert net.kinds() == [("adobe-kev", "critical", ["APSB99-01"])]
    # The follow-up named one CVE. Another of the same bulletin that is listed later is the source's to report.
    net.rows.append(kev_row("CVE-2099-1002", -days))
    assert run(cfg, http, clock) == 0
    assert net.kinds()[1:] == [("new", "critical", ["CVE-2099-1002"])]


def test_a_held_kev_row_is_reported_although_another_bulletin_with_its_cve_was_exploited_before(tmp_path):
    cfg, net, http, clock = adobe_setup(tmp_path)
    http.listed["APSB99-02"].append(LATE)
    net.rows.append(kev_row("CVE-2099-1003", 0))
    assert run(cfg, http, clock) == 0  # APSB99-02 is told for its other CVE
    listed, http.listed = http.listed, None
    net.rows.append(kev_row(LATE, 0))
    assert run(cfg, http, clock) == 1
    http.listed = {"APSB99-02": listed["APSB99-02"]}
    for _ in range(2):
        assert run(cfg, http, clock) == 0
    assert net.kinds() == [("adobe-kev", "critical", ["APSB99-02"]), ("new", "critical", [LATE])]


def test_a_row_the_adobe_pass_owes_at_the_first_kev_read_is_not_lost(tmp_path):
    """The Adobe pass ran before the source was added. Only the rows that it owes are held by the first read."""
    cfg, net, clock = kev_setup(tmp_path, "Widget", first=False)
    cfg = replace(cfg, adobe_commerce=True)
    http = Bulletins(net, APSB99_01=[LATE, "CVE-2099-1004"], APSB99_02=["CVE-2099-1003"])
    assert run(replace(cfg, sources=()), http, clock) == 0
    listed, http.listed = http.listed, None
    clock.advance(12 * DAY)  # an outage that began before the source was added
    net.rows += [kev_row(LATE, 0), kev_row("CVE-2099-1004", 0, "Gadget"), kev_row("CVE-2099-1005", -11)]
    assert run(cfg, http, clock) == 1
    assert stored(tmp_path)["kev"]["cisa"]["covered"] == [LATE]
    http.listed = {"APSB99-02": listed["APSB99-02"]}
    for _ in range(3):
        assert run(cfg, http, clock) == 0
        clock.advance(DAY)
    assert net.kinds() == [("new", "critical", [LATE])]


def test_a_row_the_adobe_pass_reports_after_the_first_kev_read_is_one_message(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget", first=False)
    cfg = replace(cfg, adobe_commerce=True)
    http = Bulletins(net, APSB99_01=[LATE])
    assert run(replace(cfg, sources=()), http, clock) == 0
    net.rows.append(kev_row(LATE, 0))
    for _ in range(3):
        assert run(cfg, http, clock) == 0
        clock.advance(DAY)
    assert net.kinds() == [("adobe-kev", "critical", ["APSB99-01"])]
    assert "covered" not in stored(tmp_path)["kev"]["cisa"]


def test_a_held_kev_row_that_lost_its_names_waits_for_them(tmp_path):
    cfg, net, http, clock = adobe_setup(tmp_path)
    listed, http.listed = http.listed, None
    net.rows.append(kev_row(LATE, 0, vendorProject="", product="", vulnerabilityName=""))
    assert run(cfg, http, clock) == 1
    clock.advance(12 * DAY)
    http.listed = {"APSB99-02": listed["APSB99-02"]}
    assert run(cfg, http, clock) == 0  # still left to the bulletin, which leaves the list in this pass
    for _ in range(2):
        assert run(cfg, http, clock) == 1
        assert LATE in stored(tmp_path)["source_health"]["cisa"]["error"]
    net.rows[-1] = kev_row(LATE, 0)
    assert run(cfg, http, clock) == 0
    assert net.kinds() == [("new", "critical", [LATE])]


@pytest.mark.parametrize("release", [True, False])
@pytest.mark.parametrize("path", ["item", "escalation", "adobe-kev"])
def test_a_parked_kev_message_is_sent_by_a_release_and_ended_by_a_drop(tmp_path, path, release):
    """One rule for the item and the escalation of the ``kev`` source and for the Adobe follow-up."""
    if path == "adobe-kev":
        cfg, net, http, clock = adobe_setup(tmp_path)
    else:
        # On record after ``dateAdded``: only the source can offer the row, and only once.
        record = {"seen": {LATE: {"at": NOW, "outcome": "backlog"}}} if path == "escalation" else {}
        cfg, net, clock = kev_setup(tmp_path, "Widget", **record)
        http = net
    net.refuse |= {LATE, "APSB99-01"}
    net.rows.append(kev_row(LATE, 2))
    for _ in range(5):
        run(cfg, http, clock)
        state = stored(tmp_path)
        assert len(state["pending"]) + len(state["parked"]) == 1, "one message, however many passes"
    assert len(state["parked"]) == 1
    assert core.manage_parked(cfg.store(), release, int(clock.now)) == 0
    net.refuse.clear()
    if path == "adobe-kev":
        http.listed.pop("APSB99-01")  # the bulletin leaves the list as well: the source must not take over
    for _ in range(4):
        assert run(cfg, http, clock) == 0
        clock.advance(DAY)
    assert [kind for kind, _, _ in net.kinds()] == ([path.replace("item", "new")] if release else [])


@pytest.mark.parametrize("release", [True, False])
def test_a_new_kev_row_whose_cve_is_in_a_parked_warning_is_reported_after_the_decision(tmp_path, release):
    """The warning was queued after ``dateAdded`` and before the row was listed, so no date rule finds it later.

    Dropped, it leaves no watch, and it did not say that the CVE is in KEV: that drop decided nothing about the row.
    """
    cfg, net, clock = kev_setup(tmp_path, "Widget", feeds=("a",))
    net.feeds["https://a.example.com/feed"] = advisory("widget", [LATE])
    net.refuse.add(LATE)
    for _ in range(5):
        run(cfg, net, clock)
    assert [entry["tag"] for entry in stored(tmp_path)["parked"]] == ["warning"]
    net.rows.append(kev_row(LATE, 2))
    for _ in range(2):
        run(cfg, net, clock)
    state = stored(tmp_path)
    assert (len(state["parked"]), state["pending"]) == (1, []), "the first message goes first"
    assert core.manage_parked(cfg.store(), release, int(clock.now)) == 0
    net.refuse.clear()
    for _ in range(4):
        assert run(cfg, net, clock) == 0
        clock.advance(DAY)
    first = [("new", "warning", [LATE])] if release else []
    assert net.kinds() == [*first, ("escalation", "critical", [LATE])]
    assert "carry" not in stored(tmp_path)


def test_a_product_added_after_the_source_was_off_brings_back_no_row(tmp_path):
    cfg, net, clock = kev_setup(tmp_path, "Widget")
    products(tmp_path)
    net.rows.append(kev_row(LATE, 0))
    assert run(cfg, net, clock) == 0
    products(tmp_path, "Widget")
    clock.advance(DAY)
    for _ in range(2):
        assert run(cfg, net, clock) == 0
    assert net.posts == []


def test_probing_a_kev_source_lists_recent_rows_in_scope_and_writes_nothing(tmp_path, capsys):
    cfg, net, clock = kev_setup(tmp_path, "Widget", first=False)
    net.rows += [kev_row(LATE, 3), kev_row("CVE-2099-1002", 3, "Gadget"), kev_row("CVE-2099-1003", 40)]
    before = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    command = ["--config", str(tmp_path / "config.yml"), "sources", "test", "cisa"]
    assert cli.main(command, env={}, http=net, clock=clock) == 0
    printed = capsys.readouterr().out
    assert LATE in printed and "1 item(s); truncated: no" in printed
    net.kev_status = 503
    assert cli.main(command, env={}, http=net, clock=clock) == 1
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == before


def test_a_carried_kev_item_keeps_its_title_only_match():
    item = core.Item(LATE, "Acme Widget", "", "PHP", 1, (LATE,), title_only=True)
    assert core.item_from_state(core.item_to_state(item)) == item
    assert "title_only" not in core.item_to_state(replace(item, title_only=False))
