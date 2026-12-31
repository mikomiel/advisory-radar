"""A retry of a Matrix message after a lost answer keeps the transaction id of the first try."""

from dataclasses import replace

import pytest

from advisory_radar import core, pipeline
from advisory_radar.config import load_config
from advisory_radar.notifiers import MatrixNotifier

NOW = 1_792_600_000


@pytest.mark.parametrize("clocks", [({}, {}), ({"queued_at": NOW - 60}, {})], ids=["none", "one"])
@pytest.mark.parametrize("digest", ["true", "false"])
def test_a_retry_of_entries_without_a_queue_time_has_the_same_transaction_id(tmp_path, digest, clocks):
    """An entry of an old release has no ``queued_at``. The retry starts from the state on disk at the first request."""
    config = tmp_path / "config.yml"
    config.write_text(f"state_path: {tmp_path}/state.json\ndigest: {digest}\nsources: []\n", encoding="utf-8")
    cfg = load_config(config, {})
    state = core.new_state()
    state["pending"] = [
        {"kind": "new", "title": f"T{n}", "body": "b", "tag": "warning", "ids": [f"CVE-2099-100{n}"], **clock}
        for n, clock in enumerate(clocks)
    ]
    cfg.store().save(state)
    sent: list[tuple[str, str]] = []

    def lost(method, url, headers=None, body=None):
        if "/rooms/" not in url:
            return 404, {}, b""
        sent.append((url, cfg.state_path.read_text(encoding="utf-8")))
        raise OSError("no answer")

    notifier = MatrixNotifier("m", "https://matrix.example.com", "token", "!abc:example.org")
    for now, language in ((NOW, "en"), (NOW + 60, "pl")):  # a digest is written again, in the language of its pass
        cfg = replace(cfg, language=language)
        assert pipeline.run_pass(cfg, [], [notifier], http=lost, clock=lambda now=now: now, sleep=lambda s: None) == 1
        cfg.state_path.write_text(sent[0][1], encoding="utf-8")  # the process ended before the answer was recorded
    assert len(sent) == 2 and sent[0][0] == sent[1][0]
