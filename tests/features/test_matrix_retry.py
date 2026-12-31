"""A retry of a Matrix message after a lost answer keeps the transaction id of the first try."""

import pytest

from advisory_radar import core
from advisory_radar.notifiers import MatrixNotifier

NOW = 1_792_600_000


@pytest.mark.parametrize("clocks", [({}, {}), ({"queued_at": NOW - 60}, {})], ids=["none", "one"])
@pytest.mark.parametrize("digest", [True, False])
def test_a_retry_of_entries_without_a_queue_time_has_the_same_transaction_id(digest, clocks):
    """An entry of an old release has no ``queued_at``, and before its first try no other time."""
    state = core.new_state()
    state["pending"] = [
        {"kind": "new", "title": f"T{n}", "body": "b", "tag": "warning", "ids": [f"CVE-2099-100{n}"], **clock}
        for n, clock in enumerate(clocks)
    ]
    urls: list[str] = []

    def lost(method, url, headers=None, body=None):
        urls.append(url)
        raise OSError("no answer")

    notifier = MatrixNotifier("m", "https://matrix.example.com", "token", "!abc:example.org")
    for now in (NOW, NOW + 60):
        assert core.deliver(state, [notifier], lost, now, digest=digest) is False
    assert len(urls) == 2 and urls[0] == urls[1]
