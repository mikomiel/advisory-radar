"""The optional NVD API key: a free credential that raises the anonymous limit from 5 to 50 requests per 30 s.

NVD is the one upstream that rate-limits the anonymous caller hard enough to shape a pass, so the key is both a
throughput and a latency decision. What must not regress: no key means no header at all (an empty ``apiKey``
would be rejected), and the anonymous pace still applies so an installation without a key stays within limits.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from pathlib import Path

import pytest

from advisory_radar import core, pipeline
from advisory_radar.config import load_config
from advisory_radar.sources import RssSource


def intel_with(
    headers: list[dict[str, str]],
    slept: list[float],
    *,
    key: str,
    monotonic: Callable[[], float] | None = None,
) -> core.Intel:
    def http(method, url, header_map, body):
        headers.append(dict(header_map))
        return 404, {}, b""  # NVD has no record for this CVE: a complete answer, and it short-circuits parsing

    clock = (lambda: 0.0) if monotonic is None else monotonic
    return core.Intel(http, {}, lambda: 0.0, slept.append, nvd_key=key, monotonic=clock)


def test_a_key_is_sent_with_the_nvd_request_and_shortens_the_pace():
    headers: list[dict[str, str]] = []
    slept: list[float] = []
    intel = intel_with(headers, slept, key="nvd-key")
    assert intel._nvd("CVE-2026-1234") == (True, None, False)
    assert headers[0]["apiKey"] == "nvd-key"
    assert headers[0]["Accept"] == "application/json"
    assert slept == [core.NVD_KEY_PACE_SECONDS]


def test_without_a_key_no_header_is_sent_and_the_anonymous_pace_applies():
    headers: list[dict[str, str]] = []
    slept: list[float] = []
    intel = intel_with(headers, slept, key="")
    assert intel._nvd("CVE-2026-1234") == (True, None, False)
    assert "apiKey" not in headers[0]
    assert slept == [core.NVD_PACE_SECONDS]


@pytest.mark.parametrize(
    ("key", "pace"),
    [("nvd-key", core.NVD_KEY_PACE_SECONDS), ("", core.NVD_PACE_SECONDS)],
    ids=["with_key", "without_key"],
)
def test_nvd_wait_subtracts_elapsed_monotonic_time(key: str, pace: float):
    headers: list[dict[str, str]] = []
    slept: list[float] = []
    now = 10.0
    intel = intel_with(headers, slept, key=key, monotonic=lambda: now)

    now += pace / 2
    assert intel._nvd("CVE-2026-1234") == (True, None, False)
    assert slept == [pytest.approx(pace / 2)]

    slept.clear()
    now += pace + 0.1
    assert intel._nvd("CVE-2026-1235") == (True, None, False)
    assert slept == []
    assert ("apiKey" in headers[0]) is bool(key)


def test_the_key_is_read_from_the_environment_and_redacted_like_any_credential(tmp_path: Path):
    path = tmp_path / "config.yml"
    path.write_text(f"sources: []\nnotifiers: []\nstate_path: {tmp_path}/state.json\nnvd_api_key: ${{NVD_API_KEY}}\n")
    cfg = load_config(path, {"NVD_API_KEY": "secret-key-value"})
    assert cfg.nvd_api_key == "secret-key-value"
    assert "secret-key-value" in cfg.secret_values


def test_the_key_stays_optional(tmp_path: Path):
    path = tmp_path / "config.yml"
    path.write_text(f"sources: []\nnotifiers: []\nstate_path: {tmp_path}/state.json\n")
    assert load_config(path, {}).nvd_api_key == ""


def test_an_unexpanded_key_fails_closed_without_echoing_the_value(tmp_path: Path):
    from advisory_radar.config import ConfigError

    path = tmp_path / "config.yml"
    path.write_text(f"sources: []\nnotifiers: []\nstate_path: {tmp_path}/state.json\nnvd_api_key: ${{NVD_API_KEY}}\n")
    assert load_config(path, {}, lenient=True).nvd_api_key == "${NVD_API_KEY}"  # state-only commands
    try:
        load_config(path, {})
    except ConfigError as exc:
        assert "NVD_API_KEY" in str(exc) and "${NVD_API_KEY} is not set" in str(exc)
    else:  # pragma: no cover - a missing secret must never be tolerated on a real pass
        raise AssertionError("a missing key reference must be a configuration error")


REJECTED = (404, {"Message": "Invalid apiKey."}, b"")
GHSA = "GHSA-aaaa-bbbb-cccc"
CVES = ("CVE-2099-0001", "CVE-2099-0002")
FEED = f"""<?xml version="1.0"?><rss version="2.0"><channel><title>T</title><link>https://feeds.example.com/</link>
<item><title>Vendor advisory {GHSA} {" ".join(CVES)}</title><link>https://vendor.example.com/a1</link>
<guid>g1</guid><description>Fix.</description></item></channel></rss>""".encode()


def upstream(nvd: list, asked: list[str]):
    """One feed item whose only score is a LOW GHSA record; NVD answers with ``nvd[0]``."""

    def http(method, url, headers, body):
        if url.startswith(core.NVD_URL):
            asked.append(url)
            return nvd[0]
        if url.startswith(core.CVE_ORG_URL):
            return 404, {}, b""
        if url.startswith(core.EPSS_URL):
            return 200, {}, b'{"data": []}'
        if url.startswith(core.OSV_URL):
            record = {"id": GHSA, "aliases": list(CVES), "database_specific": {"severity": "LOW"}}
            return 200, {}, json.dumps(record).encode()
        if url == core.KEV_URL:
            return 200, {}, b'{"catalogVersion": "1", "vulnerabilities": [{"cveID": "CVE-2099-9999"}]}'
        return 200, {}, FEED

    return http


class Notifier:
    id = "fake"

    def __init__(self):
        self.sent = []

    def send(self, entry, http):
        self.sent.append(entry)
        return 200


@pytest.mark.parametrize("header_name", ["message", "Message"])
def test_a_rejected_key_is_a_failed_lookup_asked_once(header_name: str, caplog: pytest.LogCaptureFixture):
    asked: list[str] = []
    cache: dict[str, dict] = {}
    http = upstream([(404, {header_name: "Invalid APIKEY."}, b"")], asked)
    intel = core.Intel(http, cache, lambda: 0.0, lambda s: None, nvd_key="secret-key-value")
    deferred: set[str] = set()
    with caplog.at_level(logging.WARNING, logger="advisory_radar"):
        facts = intel.cves(CVES, deferred=deferred)
    assert [facts[cve].complete for cve in CVES] == [False, False]
    assert cache == {} and deferred == set()
    assert len(asked) == 1
    assert len([record for record in caplog.records if "nvd_api_key was rejected" in record.getMessage()]) == 1
    assert "secret-key-value" not in caplog.text


@pytest.mark.parametrize("last", [core.NVD_URL, core.CVE_ORG_URL], ids=["nvd", "the_next_cve_org"])
def test_a_rejected_key_is_a_failure_also_when_an_answer_ends_the_pass_budget(last: str):
    left = [100.0]
    answers = upstream([REJECTED], [])

    def http(method, url, headers, body):
        if url.startswith(last) and (last == core.NVD_URL or intel.nvd_key_rejected):
            left[0] = 0.0
        return answers(method, url, headers, body)

    intel = core.Intel(http, {}, lambda: 0.0, lambda s: None, nvd_key="secret-key-value", remaining=lambda: left[0])
    asked = CVES[:1] if last == core.NVD_URL else CVES
    deferred: set[str] = set()
    facts = intel.cves(asked, deferred=deferred)
    assert left == [0.0]
    assert [(facts[cve].complete, facts[cve].interrupted) for cve in asked] == [(False, False)] * len(asked)
    assert deferred == set()


def test_the_header_means_nothing_when_no_key_was_sent():
    intel = core.Intel(upstream([REJECTED], []), {}, lambda: 0.0, lambda s: None)
    assert intel._nvd("CVE-2099-0001") == (True, None, False)
    assert intel.nvd_key_rejected is None


def test_a_rejected_key_sends_a_low_advisory_and_the_state_remembers_until_nvd_accepts(tmp_path: Path):
    path = tmp_path / "config.yml"
    path.write_text(
        f"sources: []\nnotifiers: []\nstate_path: {tmp_path}/state.json\n"
        "nvd_api_key: secret-key-value\nwarnings: immediately\n"
    )
    cfg = load_config(path, {})
    nvd = [REJECTED]
    notifier = Notifier()

    def one_pass(now: int) -> dict:
        assert (
            pipeline.run_pass(
                cfg,
                [RssSource("test", "https://feeds.example.com/rss")],
                [notifier],
                http=upstream(nvd, []),
                clock=lambda: float(now),
                sleep=lambda s: None,
            )
            == 0
        )
        return json.loads((tmp_path / "state.json").read_text())

    start = 4_100_000_000
    state = one_pass(start)
    assert [entry["tag"] for entry in notifier.sent] == ["warning"]
    assert state["nvd_key_rejected"] is True
    assert not set(CVES) & set(state["cache"])
    assert one_pass(start + 1)["nvd_key_rejected"] is True  # NVD was not asked: nothing has changed
    nvd[0] = (404, {}, b"")
    assert "nvd_key_rejected" not in one_pass(start + 2 * core.DAY)
