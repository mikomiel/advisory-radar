"""``advisory-radar check-update [--json]``: opt-in release check, never run by the service or a pass."""

from __future__ import annotations

import json
from collections.abc import Callable

import pytest

import advisory_radar
from advisory_radar import cli, updates

RELEASE = {
    "tag_name": "v0.9.0",
    "html_url": "https://github.com/mikomiel/advisory-radar/releases/tag/v0.9.0",
}


def serving(
    payload: object = RELEASE,
    *,
    status: int = 200,
    raw: bytes | None = None,
    seen: list[tuple[str, str, dict[str, str], bytes | None]] | None = None,
) -> Callable[[str, str, dict[str, str], bytes | None], tuple[int, dict[str, str], bytes]]:
    body = raw if raw is not None else json.dumps(payload).encode("utf-8")

    def http(method: str, url: str, headers: dict[str, str], request_body: bytes | None):
        if seen is not None:
            seen.append((method, url, dict(headers), request_body))
        return status, {}, body

    return http


def test_update_available_uses_github_release_and_reports_canonical_url():
    seen: list[tuple[str, str, dict[str, str], bytes | None]] = []
    result = updates.check_for_update(serving(seen=seen), current_version="0.8.0")
    assert result == {
        "current_version": "0.8.0",
        "latest_version": "0.9.0",
        "status": "update_available",
        "update_available": True,
        "release_url": "https://github.com/mikomiel/advisory-radar/releases/tag/v0.9.0",
    }
    assert seen == [
        (
            "GET",
            updates.RELEASE_API_URL,
            {
                "Accept": "application/vnd.github+json",
                "User-Agent": "advisory-radar/0.8.0",
            },
            None,
        )
    ]


@pytest.mark.parametrize(
    ("current", "latest", "status", "available"),
    [
        ("0.8.0", "0.8.0", "up_to_date", False),
        ("0.10.0", "0.9.0", "up_to_date", False),
        ("0.8.1", "0.9.0", "update_available", True),
        ("0.9.0", "0.10.0", "update_available", True),
    ],
)
def test_semver_order_decides_update_availability(current, latest, status, available):
    payload = {
        "tag_name": f"v{latest}",
        "html_url": f"https://github.com/mikomiel/advisory-radar/releases/tag/v{latest}",
    }
    result = updates.check_for_update(serving(payload), current_version=current)
    assert (result["status"], result["update_available"]) == (status, available)


def test_a_dev_build_or_unprintable_current_version_is_not_an_update():
    result = updates.check_for_update(serving(), current_version="0.8.0.dev0")
    assert (result["current_version"], result["status"], result["update_available"]) == (
        "0.8.0.dev0",
        "dev_build",
        False,
    )
    hidden = updates.check_for_update(serving(), current_version="\x1b[31mbad")
    assert hidden["current_version"] == "dev"


def test_a_leading_v_on_the_current_version_is_normalized():
    result = updates.check_for_update(serving(), current_version="v0.8.0")
    assert result["current_version"] == "0.8.0"
    assert result["status"] == "update_available"


def test_a_missing_release_url_falls_back_to_the_canonical_tag_url():
    result = updates.check_for_update(serving({"tag_name": "v0.9.0"}), current_version="0.8.0")
    assert result["release_url"] == "https://github.com/mikomiel/advisory-radar/releases/tag/v0.9.0"


@pytest.mark.parametrize(
    ("payload", "status", "raw", "message"),
    [
        (RELEASE, 0, None, "request failed"),
        (RELEASE, 403, None, "unexpected HTTP status 403"),
        (RELEASE, 301, None, "unexpected HTTP status 301"),
        (RELEASE, 200, b"not json", "invalid JSON response"),
        ([], 200, None, "invalid JSON response"),
        ({}, 200, None, "invalid release tag format"),
        ({"tag_name": 9}, 200, None, "invalid release tag format"),
        ({"tag_name": "0.9.0"}, 200, None, "invalid release tag format"),
        ({"tag_name": "v0.9"}, 200, None, "invalid release tag format"),
        ({"tag_name": "v0.9.0-rc.1"}, 200, None, "invalid release tag format"),
        ({"tag_name": "v01.9.0"}, 200, None, "invalid release tag format"),
        (
            {"tag_name": "v0.9.0", "html_url": "https://evil.example/releases/tag/v0.9.0"},
            200,
            None,
            "release URL has unexpected host or prefix",
        ),
        (
            {"tag_name": "v0.9.0", "html_url": "https://github.com/mikomiel/advisory-radar/releases/tag/v0.9.1"},
            200,
            None,
            "release URL has unexpected host or prefix",
        ),
        (
            {
                "tag_name": "v0.9.0",
                "html_url": "https://github.com/mikomiel/advisory-radar/releases/tag/v0.9.0?x=1",
            },
            200,
            None,
            "release URL has unexpected host or prefix",
        ),
        (
            {"tag_name": "v0.9.0", "html_url": "https://user@github.com/mikomiel/advisory-radar/releases/tag/v0.9.0"},
            200,
            None,
            "release URL has unexpected host or prefix",
        ),
        (
            {"tag_name": "v0.9.0", "html_url": "https://github.com/mikomiel/advisory-radar/releases/tag/v0.9.0\n"},
            200,
            None,
            "release URL has unexpected host or prefix",
        ),
    ],
)
def test_bad_responses_fail_closed(payload, status, raw, message):
    with pytest.raises(updates.UpdateCheckError, match=message):
        updates.check_for_update(serving(payload, status=status, raw=raw), current_version="0.8.0")


def test_an_oversized_body_is_refused():
    with pytest.raises(updates.UpdateCheckError, match="exceeds 1 MiB limit"):
        updates.check_for_update(serving(raw=b"x" * (updates.MAX_RESPONSE_BYTES + 1)), current_version="0.8.0")


def test_a_transport_exception_is_not_echoed():
    def failing(method, url, headers, body):
        raise RuntimeError("https://secret.example/token")

    with pytest.raises(updates.UpdateCheckError, match="^request failed$"):
        updates.check_for_update(failing, current_version="0.8.0")


def test_cli_check_update_human_output_needs_no_config(monkeypatch, capsys):
    monkeypatch.setattr(updates, "CURRENT_VERSION", "0.8.0")
    code = cli.main(["check-update"], env={}, http=serving())
    assert code == 0
    assert capsys.readouterr().out.splitlines() == [
        "update available: 0.8.0 -> 0.9.0",
        "release: https://github.com/mikomiel/advisory-radar/releases/tag/v0.9.0",
        "upgrade: see docs/deployment.md#image-tags-updates-and-rollback",
    ]


def test_cli_check_update_json_is_single_deterministic_line(monkeypatch, capsys):
    monkeypatch.setattr(updates, "CURRENT_VERSION", "0.8.0")
    code = cli.main(["check-update", "--json"], env={}, http=serving())
    assert code == 0
    output = capsys.readouterr().out
    assert output.count("\n") == 1
    assert json.loads(output) == {
        "current_version": "0.8.0",
        "latest_version": "0.9.0",
        "release_url": "https://github.com/mikomiel/advisory-radar/releases/tag/v0.9.0",
        "status": "update_available",
        "update_available": True,
    }


def test_cli_check_update_reports_failure_with_exit_one(monkeypatch, caplog):
    monkeypatch.setattr(updates, "CURRENT_VERSION", "0.8.0")
    assert cli.main(["check-update"], env={}, http=serving(status=403)) == 1
    assert "check-update: unexpected HTTP status 403" in caplog.text


def test_cli_version_flag_prints_the_package_version(capsys):
    with pytest.raises(SystemExit) as exited:
        cli.main(["--version"])
    assert exited.value.code == 0
    assert capsys.readouterr().out == f"advisory-radar {advisory_radar.__version__}\n"


def test_check_update_json_flag_parses():
    assert cli._parser().parse_args(["check-update", "--json"]).json is True
