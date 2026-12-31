"""The ``nvd_recent`` source, run through whole passes against a fake NVD that filters and pages like the real one."""

from __future__ import annotations

import json
import time
import urllib.parse
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from advisory_radar import cli, core, http, nvd, pipeline
from advisory_radar.config import load_config
from advisory_radar.sources import NVD_OVERLAP, NVD_WINDOW
from advisory_radar.state import SourceError, save_state
from advisory_radar.watchlist import Policy, Product
from advisory_radar.web import create_app
from test_config_forms import SOURCE_BODY, Page
from test_enrichment import DAY, Scored, advisory, kev_row, products
from test_pass_budget import NOW, Clock, config, prepare, run, signed_in, stored

HOUR = 3600
FEED = "https://a.example.com/feed"


def cve(number: int) -> str:
    return f"CVE-2099-{number}"


def names(vendor: object = "Acme", product: object = "Widget", **fields: object) -> dict:
    return {"vendor": vendor, "product": product, "versions": [{"version": "1", "status": "affected"}], **fields}


def row(number: int, at: float, *affected: dict, text: str = "A flaw lets a user read files.", **fields) -> dict:
    """A synthetic record published at ``at``, of Acme Widget unless ``affected`` says otherwise."""
    return {
        "id": cve(number),
        "published": datetime.fromtimestamp(at, UTC).strftime("%Y-%m-%dT%H:%M:%S.123"),
        "vulnStatus": "Received",
        "descriptions": [{"lang": "es", "value": "Un fallo."}, {"lang": "en", "value": text}],
        "affected": [{"source": "cna@example.com", "affectedData": list(affected or (names(),))}],
        **fields,
    }


class Nvd(Scored):
    """``Scored`` with the publication-date search of the NVD API.

    ``answers`` holds what the next searches get instead: a whole response, or fields to replace in the document.
    """

    def __init__(self, clock: Clock) -> None:
        super().__init__(clock)
        self.rows: list[object] = []
        self.queries: list[dict[str, str]] = []
        self.asked: list[float] = []
        self.keys: list[str | None] = []
        self.answers: list[object] = []
        self.stalled = False
        self.listed: list[dict] = [{"cveID": "CVE-2020-0001"}]

    def __call__(self, method, url, headers, body):
        if url == core.KEV_URL:
            return 200, {}, json.dumps({"vulnerabilities": self.listed}).encode()
        if "pubStartDate" not in url:
            return super().__call__(method, url, headers, body)
        if self.stalled:
            self.clock.advance(http.ceiling_left())
            return 0, {}, b""
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        self.calls.append(url)
        self.queries.append(query)
        self.asked.append(self.clock.now)
        self.keys.append(headers.get("apiKey"))
        self.clock.advance(1)
        answer = self.answers.pop(0) if self.answers else None
        if isinstance(answer, tuple):
            return answer
        start, end = (query[key].removesuffix("Z") for key in ("pubStartDate", "pubEndDate"))

        def published(entry: object) -> str:
            value = entry.get("published") if isinstance(entry, dict) else None
            return value if isinstance(value, str) else start

        found = sorted((entry for entry in self.rows if start <= published(entry) <= end), key=published)
        index = int(query["startIndex"])
        page = [{"cve": entry} for entry in found[index : index + int(query["resultsPerPage"])]]
        document = {"startIndex": index, "totalResults": len(found), "vulnerabilities": page}
        return 200, {}, json.dumps({**document, **(answer or {})}).encode()

    def sent(self) -> list[list[str]]:
        return [post["ids"] for post in self.posts]


def setup(tmp_path: Path, *watched: str, feeds: tuple[str, ...] = (), first: bool = True, options: str = "", **extra):
    """(cfg, net, clock) of an installation with an ``nvd_recent`` source, after its first pass unless not ``first``."""
    prepare(tmp_path, seeded=dict.fromkeys(feeds, True))
    products(tmp_path, *watched)
    config(tmp_path, ids=feeds or ("a",), **extra)
    path = tmp_path / "config.yml"
    text = path.read_text()
    if not feeds:
        text = text.replace(f"  - id: a\n    type: rss\n    url: {FEED}\n", "")
    path.write_text(text.replace("sources:\n", f"sources:\n  - id: nvd\n    type: nvd_recent\n{options}", 1))
    cfg = load_config(path, {})
    clock = Clock()
    net = Nvd(clock)
    if first:
        assert run(cfg, net, clock) == 0
        assert net.posts == []
        clock.advance(2 * HOUR)
    return cfg, net, clock


def health(tmp_path: Path) -> dict:
    return stored(tmp_path)["source_health"]["nvd"]


def origins(tmp_path: Path) -> list[str]:
    """The source of each delivered message, oldest first."""
    events = sorted(stored(tmp_path)["deliveries"].values(), key=lambda event: event["queued_at"])
    return [event["source_id"] for event in events]


def test_a_new_cve_of_a_watched_product_is_one_message(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    text = "A flaw [here](https://evil.example.com) lets @everyone read files. " + "x" * 900
    net.rows = [row(1001, NOW + HOUR, text=text), row(1002, NOW + HOUR, names(product="Gadget"))]
    for _ in range(14):
        assert run(cfg, net, clock) == 0
        clock.advance(2 * HOUR)
    [post] = net.posts
    assert post["ids"] == [cve(1001)]
    assert "Acme Widget: A flaw" in post["title"] and len(post["title"]) <= 200
    assert f"<https://nvd.nist.gov/vuln/detail/{cve(1001)}>" in post["body"]
    assert "[here](" not in post["body"] and "@everyone" not in post["body"] and "x" * 500 not in post["body"]
    [event] = stored(tmp_path)["deliveries"].values()
    assert (event["source_id"], event["products"]) == ("nvd", ["widget"])
    assert cve(1002) not in stored(tmp_path)["seen"], "a CVE out of scope claims nothing"


@pytest.mark.parametrize(
    ("watched", "affected", "matches"),
    [
        ("node-exporter", names("Prometheus", "Node Exporter"), True),
        ("Node Exporter", names("prometheus", "node_exporter"), True),
        ("acme widget", names("Acme", "Widget"), True),
        ("Widget", names("n/a", "widget"), True),
        ("n/a", names("n/a", "Gadget"), False),
        ("unknown", names("Unknown", "Gadget"), False),
        ("tar-fs", names(None, None, packageName="tar-fs"), True),
        ("widget-core", names("example", "library", packageName="@example/widget-core"), True),
        ("Widget", names("Acme", "Widgets"), False),
        ("PHP", names("Acme", "Webmail", cpes=["cpe:2.3:a:php:php:*"], modules=["php"]), False),
        ("Redis", names("Acme", "Webmail"), False),  # only the description names it
        ("linux", names("Linux", "Linux"), False),
        ("linux", names("n/a", "linux_kernel"), False),
        ("Linux Kernel", names("Linux", "Kernel"), False),
        ("linux", names("kernel.org", "Linux Kernel"), False),
        ("linux", names("Red Hat", "Red Hat Enterprise Linux 9"), True),
        ("linux", names("Oracle", "Linux"), True),
    ],
)
def test_only_vendor_product_and_package_names_match(tmp_path, watched, affected, matches):
    cfg, net, clock = setup(tmp_path, "Other")
    scope = json.loads((tmp_path / "watchlist.json").read_text())
    scope["products"] = [{"id": "listed", "aliases": [watched], "domains": ["nvd.nist.gov"]}]
    (tmp_path / "watchlist.json").write_text(json.dumps(scope))
    net.rows = [row(1001, NOW + HOUR, affected, text="A flaw in Redis and in a PHP application.")]
    assert run(cfg, net, clock) == 0
    assert net.sent() == ([[cve(1001)]] if matches else [])


def test_each_affected_product_is_judged_on_its_own(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    products(tmp_path, "Widget", "Gadget", excluded=("gadget",))
    net.rows = [
        row(1001, NOW + HOUR, names(product="Gadget"), names("Linux", "Linux"), names()),
        row(1002, NOW + HOUR, names(product="Gadget")),
    ]
    assert run(cfg, net, clock) == 0
    assert net.sent() == [[cve(1001)]]
    assert "Acme Widget:" in net.posts[0]["title"], "the title names the product that matched"


def test_a_name_does_not_span_two_affected_products_and_survives_a_carry():
    policy = Policy(("*",), (), (Product("listed", ("Widget Beta",), (), False),))
    item = core.Item("g", "Widget Beta", "", "Widget Beta", 1, (), names="Acme Widget\nBeta Tool")
    assert core.matched_products(item, policy) == ()
    assert core.item_from_state(core.item_to_state(item)) == item
    assert "names" not in core.item_to_state(replace(item, names=""))


def test_the_first_read_sends_nothing_and_hides_no_vendor_advisory(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget", feeds=("a",), first=False)
    net.rows = [row(1001, NOW - HOUR), row(1002, NOW - 20 * HOUR)]
    assert run(cfg, net, clock) == 0
    assert net.posts == [] and stored(tmp_path)["seen"] == {}
    assert len(net.queries) == 1
    clock.advance(2 * HOUR)
    net.feeds[FEED] = advisory("widget", [cve(1001)])
    assert run(cfg, net, clock) == 0
    assert net.sent() == [[cve(1001)]]


def test_a_record_that_nvd_lists_late_is_sent_once(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    net.rows = [row(1001, NOW + HOUR)]
    assert run(cfg, net, clock) == 0
    net.rows.append(row(1002, NOW - 10 * HOUR))  # dated before both reads, but not in their answers
    for _ in range(14):
        clock.advance(2 * HOUR)
        assert run(cfg, net, clock) == 0
    assert net.sent() == [[cve(1001)], [cve(1002)]]
    assert stored(tmp_path)["nvd_recent"]["nvd"]["known"] == [], "the cursor keeps the ids of the overlap only"


def test_a_product_added_later_does_not_replay_the_overlap(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    net.rows = [row(1001, NOW + HOUR, names(product="Gadget"))]
    assert run(cfg, net, clock) == 0
    products(tmp_path, "Widget", "Gadget")
    clock.advance(2 * HOUR)
    assert run(cfg, net, clock) == 0
    assert net.posts == []


def test_a_record_without_products_is_read_again_and_then_reported(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    net.rows = [
        row(1001, NOW + HOUR, affected=[]),
        row(1002, NOW + HOUR, names("n/a", "n/a")),
        row(1003, NOW + HOUR, vulnStatus="Rejected", affected=[]),
    ]
    assert run(cfg, net, clock) == 0
    net.rows[0] = row(1001, NOW + HOUR)  # the names arrive after the publication
    clock.advance(2 * HOUR)
    assert run(cfg, net, clock) == 0
    assert net.sent() == [[cve(1001)]]
    clock.advance(DAY)
    assert run(cfg, net, clock) == 1
    error = health(tmp_path)["error"]
    assert cve(1002) in error and cve(1003) not in error
    assert run(cfg, net, clock) == 0, "it is said once"


def test_a_rejected_record_is_left_out(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    net.rows = [row(1001, NOW + HOUR, vulnStatus="Rejected")]
    assert run(cfg, net, clock) == 0
    assert net.posts == []


def test_a_malformed_row_is_a_problem_and_the_others_are_read(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    broken = [None, "x", {"id": "nonsense"}, {**row(1002, NOW + HOUR), "published": 5}]
    odd = row(1003, NOW + HOUR, descriptions=None, affected=[None, {"affectedData": ["x", names("Example", 7)]}])
    net.rows = [*broken, row(1001, NOW + HOUR), odd]
    assert run(cfg, net, clock) == 1
    assert net.sent() == [[cve(1001)]]
    assert "4 record(s) without a usable CVE id or date" in health(tmp_path)["error"]
    clock.advance(2 * HOUR)
    assert run(cfg, net, clock) == 0, "the same rows are still in the overlap and are said once"
    net.rows.append({"id": "nonsense"})
    clock.advance(2 * HOUR)
    assert run(cfg, net, clock) == 1


def test_every_page_is_read_at_the_nvd_pace_and_leaves_the_enrichment_its_calls(tmp_path, monkeypatch):
    monkeypatch.setattr(nvd, "PAGE_SIZE", 2)
    left: list[int] = []
    lookup = core.Intel.cves

    def spy(self, *args, **kwargs):
        left.append(self._nvd_left)
        return lookup(self, *args, **kwargs)

    monkeypatch.setattr(core.Intel, "cves", spy)
    cfg, net, clock = setup(tmp_path, "Widget")
    net.rows = [row(1000 + number, NOW + number) for number in range(1, 6)]
    net.asked.clear()
    net.queries.clear()
    assert run(cfg, net, clock) == 0
    assert [query["startIndex"] for query in net.queries] == ["0", "2", "4"]
    gaps = [later - earlier for earlier, later in zip(net.asked, net.asked[1:], strict=False)]
    assert min(gaps) >= core.NVD_PACE_SECONDS
    assert left[-1] == core.MAX_NVD_CALLS
    assert net.sent() == [[cve(1000 + number)] for number in range(1, 6)]


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        ((503, {}, b""), "HTTP 503"),
        ((429, {}, b""), "HTTP 429"),
        ((403, {}, b""), "HTTP 403"),
        ((0, {}, b""), "no answer"),
        ((200, {}, b"{"), "unusable page"),
        ((200, {}, b"{}"), "unusable page"),
        ({"vulnerabilities": []}, "unusable page"),
        ({"startIndex": 0}, "unusable page"),
        ({"totalResults": 9}, "changed while its pages were read"),
    ],
)
def test_a_failure_in_the_middle_keeps_the_cursor_and_loses_nothing(tmp_path, monkeypatch, answer, reason):
    monkeypatch.setattr(nvd, "PAGE_SIZE", 2)
    cfg, net, clock = setup(tmp_path, "Widget")
    before = stored(tmp_path)["nvd_recent"]
    net.rows = [row(1000 + number, NOW + number) for number in range(1, 4)]
    net.answers = [None, answer]
    assert run(cfg, net, clock) == 1
    assert reason in health(tmp_path)["error"] and health(tmp_path)["ok"] is False
    assert stored(tmp_path)["nvd_recent"] == before and net.posts == []
    assert run(cfg, net, clock) == 0, "a failed read is due again on the next pass"
    assert net.sent() == [[cve(1001)], [cve(1002)], [cve(1003)]]


def test_a_body_over_the_response_limit_is_a_failed_read():
    """The transport hands over a cut document, which is no page."""
    document = {"startIndex": 0, "totalResults": 1, "vulnerabilities": [{"cve": row(1001, NOW)}]}
    body = json.dumps(document).encode()
    assert len(nvd.read_published(lambda query: (200, {}, body), NOW - DAY, NOW)[0]) == 1
    with pytest.raises(SourceError, match="unusable page"):
        nvd.read_published(lambda query: (200, {}, body[:-2]), NOW - DAY, NOW)


def test_a_rejected_key_is_a_failed_read_and_is_not_written_anywhere(tmp_path, caplog):
    """NVD answers 404 to a key it does not know, which must not read as "no such CVE"."""
    cfg, net, clock = setup(tmp_path, "Widget", nvd_api_key="synthetic-example")
    assert net.keys == ["synthetic-example"]
    net.answers = [(404, {"Message": "Invalid apiKey."}, b"")]
    assert run(cfg, net, clock) == 1
    assert "HTTP 404 (Invalid apiKey.)" in health(tmp_path)["error"]
    assert "synthetic-example" not in caplog.text + (tmp_path / "state.json").read_text()
    assert all("synthetic-example" not in url for url in net.calls)
    assert stored(tmp_path)["nvd_key_rejected"] is True, "the dashboard says it"
    clock.advance(2 * HOUR)
    assert run(cfg, net, clock) == 0
    assert "nvd_key_rejected" not in stored(tmp_path), "NVD took the key again"


def test_after_a_rejected_key_no_other_request_is_sent_in_the_pass(tmp_path):
    clock = Clock()
    net = Nvd(clock)
    net.answers = [(404, {"Message": "Invalid apiKey."}, b"")]
    intel = core.Intel(net, {}, clock, clock.advance, nvd_key="synthetic-example")
    assert intel.nvd("pubStartDate=x&pubEndDate=y&startIndex=0")[0] == 404
    with pytest.raises(SourceError, match="rejected the configured nvd_api_key"):
        intel.nvd("pubStartDate=x&pubEndDate=y&startIndex=0")
    assert len(net.queries) == 1


@pytest.mark.parametrize("days", [5, 30, 200])
def test_a_long_gap_is_caught_up_without_losing_or_repeating_a_record(tmp_path, days):
    cfg, net, clock = setup(tmp_path, "Widget")
    net.rows = [row(1000 + day, NOW + day * DAY + HOUR) for day in range(0, days, max(1, days // 8))]
    clock.advance(days * DAY)
    for _ in range(150):
        code = run(cfg, net, clock)
        assert ("behind: read up to" in health(tmp_path)["error"]) is bool(code)
        clock.advance(900)
        if code == 0:
            break
    for _ in range(3):
        assert run(cfg, net, clock) == 0
    assert sorted(net.sent()) == sorted([entry["id"]] for entry in net.rows)
    for query in net.queries:
        start, end = (datetime.fromisoformat(query[key]).timestamp() for key in ("pubStartDate", "pubEndDate"))
        assert NVD_OVERLAP <= end - start <= NVD_WINDOW


def test_a_source_enabled_again_reports_what_it_missed(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    net.rows = [row(1001, NOW + DAY)]
    clock.advance(12 * DAY)
    assert run(replace(cfg, sources=()), net, clock) == 0
    assert [run(cfg, net, clock) for _ in range(7)] == [1] * 6 + [0], "three days per pass, one of them read again"
    assert net.sent() == [[cve(1001)]]


def test_a_damaged_cursor_fails_instead_of_starting_over(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    state = stored(tmp_path)
    state["nvd_recent"]["nvd"] = {"until": "yesterday", "known": []}
    save_state(cfg.state_path, state)
    assert run(cfg, net, clock) == 1
    assert "not starting over" in health(tmp_path)["error"]


def test_it_is_read_every_two_hours_unless_the_entry_says_otherwise(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    for _ in range(16):
        assert run(cfg, net, clock) == 0
        clock.advance(900)
    assert len(net.queries) == 3, "the first read, and two in four hours"
    cfg, _, _ = setup(tmp_path, "Widget", options="    interval: 6h\n", first=False)
    assert cfg.source_intervals == {"nvd": 6 * HOUR}


def test_a_slow_api_leaves_the_other_sources_their_turn(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget", feeds=("a",))
    before = stored(tmp_path)["nvd_recent"]
    net.stalled = True
    net.feeds[FEED] = advisory("widget", [cve(1001)])
    assert run(cfg, net, clock) == 0, "the budget ended the read, which is no fault of the pass"
    assert net.sent() == [[cve(1001)]]
    assert stored(tmp_path)["nvd_recent"] == before and health(tmp_path)["ok"] is False


@pytest.mark.parametrize("turn", [0, 1])
def test_a_feed_item_and_an_nvd_record_in_one_pass_are_one_message(tmp_path, turn):
    cfg, net, clock = setup(tmp_path, "Widget", feeds=("a",))
    state = stored(tmp_path)
    state["classify_turn"] = turn  # whichever of the two the rotation would start with
    save_state(cfg.state_path, state)
    net.rows = [row(1001, NOW + HOUR)]
    net.feeds[FEED] = advisory("widget", [cve(1001)])
    for _ in range(3):
        assert run(cfg, net, clock) == 0
        clock.advance(2 * HOUR)
    assert origins(tmp_path) == ["a"]


def test_a_cve_a_feed_delivered_before_is_not_sent_again(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget", feeds=("a",))
    net.feeds[FEED] = advisory("widget", [cve(1001)])
    assert run(cfg, net, clock) == 0
    clock.advance(2 * HOUR)
    net.rows = [row(1001, clock.now - HOUR)]
    assert run(cfg, net, clock) == 0
    assert origins(tmp_path) == ["a"]


@pytest.mark.parametrize(("guid", "sent"), [("widget", ["nvd"]), ("GHSA-aaaa-bbbb-cccc widget", ["nvd", "a"])])
def test_a_vendor_advisory_after_the_nvd_message_follows_the_present_rule(tmp_path, guid, sent):
    """The CVE alone is a duplicate; an advisory that also names an identifier not on record is still sent."""
    cfg, net, clock = setup(tmp_path, "Widget", feeds=("a",))
    net.rows = [row(1001, NOW + HOUR)]
    assert run(cfg, net, clock) == 0
    net.feeds[FEED] = advisory(guid, [cve(1001)])
    for _ in range(3):
        clock.advance(2 * HOUR)
        assert run(cfg, net, clock) == 0
    assert origins(tmp_path) == sent


def test_a_cve_that_nvd_brought_first_escalates_when_it_enters_kev(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    net.rows = [row(1001, NOW + HOUR)]
    assert run(cfg, net, clock) == 0
    net.listed.append(kev_row(cve(1001), 0))
    clock.advance(2 * HOUR)
    assert run(cfg, net, clock) == 0
    assert [post["kind"] for post in net.posts] == ["new", "escalation"]


@pytest.mark.parametrize(("excluded", "kinds"), [("gadget", ["new", "escalation"]), ("acme-widget", ["new"])])
def test_a_late_kev_addition_is_held_back_by_an_excluded_product_and_not_by_a_word(tmp_path, excluded, kinds):
    cfg, net, clock = setup(tmp_path, "Widget")
    net.rows = [row(1001, NOW + HOUR, text="A flaw that the gadget library brings in.")]
    assert run(cfg, net, clock) == 0
    products(tmp_path, "Widget", excluded=(excluded,))
    clock.advance(20 * DAY)
    net.listed.append(kev_row(cve(1001), -20))
    run(cfg, net, clock)  # it exits non-zero: the source has 20 days to catch up on
    assert [post["kind"] for post in net.posts] == kinds


def test_an_excluded_product_in_the_heading_counts_when_a_feed_only_links_to_nvd():
    """The heading of a feed item is text, so a word after the CVE id counts there; that of an NVD record is a name."""
    event = {"source": "CVE-2099-1001: Gadget flaw", "link": "https://nvd.nist.gov/vuln/detail/CVE-2099-1001"}
    policy = Policy(products=(), excluded_products=("gadget",), debian_source_packages=("*",))
    assert core._left_scope(event, policy)
    assert not core._left_scope({**event, "source": "Acme Widget: gadget flaw", "by_name": True}, policy)


def test_an_emptied_product_list_turns_it_off_at_once(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    assert run(cfg, net, clock) == 0
    asked = len(net.queries)
    products(tmp_path)
    clock.advance(HOUR // 4)
    assert run(cfg, net, clock) == 0
    assert health(tmp_path)["off"] is True and "nvd" not in stored(tmp_path).get("nvd_recent", {})
    assert len(net.queries) == asked


def test_a_clock_that_was_ahead_leaves_no_hole(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    clock.advance(3 * DAY)
    run(cfg, net, clock)
    run(cfg, net, clock)
    clock.advance(-2 * DAY)  # corrected, one real day later
    net.rows = [row(1001, NOW + 3 * HOUR), row(1002, NOW + 23 * HOUR)]
    assert run(cfg, net, clock) == 0
    assert sorted(net.sent()) == [[cve(1001)], [cve(1002)]]


def test_carried_records_go_when_the_product_list_is_emptied(tmp_path):
    cfg, net, clock = setup(tmp_path, "Widget")
    state = stored(tmp_path)
    item = core.Item("g", "Acme Widget: a flaw", "", "", NOW, (cve(1001),), names="Acme Widget")
    state["carry"] = {"nvd": [core.item_to_state(item)]}
    (tmp_path / "state.json").write_text(json.dumps(state))
    products(tmp_path)
    assert run(cfg, net, clock) == 0
    assert net.posts == [] and "nvd" not in stored(tmp_path).get("carry", {})


def test_without_products_it_is_off_asks_nothing_and_says_so(tmp_path, capsys):
    cfg, net, clock = setup(tmp_path, first=False)
    net.rows = [row(1001, NOW - HOUR)]
    assert run(cfg, net, clock) == 0
    assert health(tmp_path)["off"] is True and "nvd_recent" not in stored(tmp_path)
    assert cli.main(["--config", str(tmp_path / "config.yml"), "sources", "test", "nvd"], env={}, http=net) == 1
    assert "off: the watchlist has no products" in capsys.readouterr().out
    assert net.queries == []
    token = "secret-token-0123456789abcdef"
    client = TestClient(create_app(cfg, {"ADVISORY_RADAR_AUTH_TOKEN": token}, clock=clock))
    signed_in(client, token)
    page = client.get("/sources?state=off").text
    assert "<b>nvd</b>" in page and "off: the watchlist has no products" in page
    assert "This product uses the NVD API but is not endorsed or certified by the NVD." in page


def test_sources_test_lists_the_matches_of_three_days_and_writes_nothing(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(pipeline.time, "sleep", lambda seconds: None)
    cfg, net, clock = setup(tmp_path, "Widget", first=False)
    net.rows = [row(1001, NOW - 2 * DAY), row(1002, NOW - 4 * DAY), row(1003, NOW - HOUR, names(product="Gadget"))]
    before = {path.name: path.read_bytes() for path in tmp_path.iterdir()}
    command = ["--config", str(tmp_path / "config.yml"), "sources", "test", "nvd"]
    assert cli.main(command, env={}, http=net, clock=clock) == 0
    printed = capsys.readouterr().out
    assert cve(1001) in printed and "1 item(s); truncated: no" in printed
    net.answers = [(403, {}, b"")]
    assert cli.main(command, env={}, http=net, clock=clock) == 1
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == before


def test_the_source_is_probed_on_the_configuration_page(tmp_path, monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    net = Nvd(Clock())
    page = Page(tmp_path, body=SOURCE_BODY, http=net)
    net.rows = [row(1001, NOW - HOUR)]
    form = page.get("/config?add_source=nvd_recent").text
    assert "can be noisy" in form
    new = {"new:type": "nvd_recent", "new:id": "nvd"}
    assert "off: the watchlist has no products" in page.post("/config/sources/probe", **new).text
    products(tmp_path, "Widget")
    answered = page.post("/config/sources/probe", **new).text
    assert "Answered with 1 entry." in answered and "Acme Widget: A flaw" in answered
