"""The wiring of ExactMerge: who may start it, what it may do, and the policy it enforces.

ExactMerge owns the rules and tests them. What is left to get wrong here is the wiring, so these assertions read the
effective YAML of the workflows and pin the removed legacy automation.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest
import yaml

GITHUB = Path(__file__).resolve().parents[1] / ".github"
DEFAULT_BRANCH = "${{ github.event.repository.default_branch }}"
REVIEW = {"contents": "read", "pull-requests": "read", "checks": "read", "statuses": "write"}
EXACTMERGE = "exactmerge.yml"
EXACTMERGE_JOBS = ("gate", "merge", "advance")
ADVANCE_PERMISSIONS = {"contents": "read"}
MERGE = {
    "contents": "write",
    "pull-requests": "write",
    "issues": "write",
    "checks": "read",
    "actions": "read",
    "statuses": "read",
}


def workflow(name: str) -> dict:
    return yaml.safe_load((GITHUB / "workflows" / name).read_text())


def triggers(document: dict) -> dict:
    return document.get("on", document.get(True))  # YAML 1.1 reads a bare `on` as a boolean


def test_the_legacy_automation_is_removed():
    for name in ("review-gate.yml", "automerge.yml", "review-signal.yml"):
        assert not (GITHUB / "workflows" / name).exists(), name
    for name in (
        "automerge_loop.py",
        "delete_merged_branch.py",
        "guard_sensitive_paths.py",
        "review_gate_plan.py",
        "review_state.py",
    ):
        assert not (GITHUB.parent / "scripts" / name).exists(), name
    for name in (
        "test_automerge_loop.py",
        "test_delete_merged_branch.py",
        "test_guard_sensitive_paths.py",
        "test_review_gate_plan.py",
        "test_review_gate_workflow.py",
        "test_review_signal.py",
        "test_review_state.py",
    ):
        assert not (GITHUB.parent / "tests" / name).exists(), name
    for path in (GITHUB / "workflows").glob("*.yml"):
        assert "EXACTMERGE_ACTIVE" not in path.read_text(), path.name
    document = workflow(EXACTMERGE)
    assert workflow(EXACTMERGE)["jobs"]["merge"]["if"] == (
        "!cancelled() && (needs.gate.result == 'success' || needs.gate.result == 'failure')"
    )
    assert document["jobs"]["advance"]["if"] == (
        "!cancelled() && (needs.merge.result == 'success' || needs.merge.result == 'failure')"
    )
    assert "if" not in document["jobs"]["gate"]


def test_exactmerge_runs_only_from_the_default_branch_and_a_full_pin():
    document = workflow(EXACTMERGE)
    assert sorted(triggers(document)) == ["schedule", "workflow_run"]
    assert triggers(document)["workflow_run"] == {
        "workflows": ["ci", "e2e", "review relay"],
        "types": ["completed"],
    }
    assert triggers(document)["schedule"] == [{"cron": "7 * * * *"}]
    assert set(document) - {True, "on"} == {"name", "permissions", "concurrency", "jobs"}
    assert document["permissions"] == {}
    assert document["concurrency"]["cancel-in-progress"] is False
    assert set(document["jobs"]) == {"gate", "merge", "release", "advance"}
    for job_id, mode, permissions, needs in (
        ("gate", "review", REVIEW, None),
        ("merge", "merge", MERGE, "gate"),
    ):
        job = document["jobs"][job_id]
        expected_keys = {"runs-on", "timeout-minutes", "permissions", "steps"}
        if mode == "merge":
            expected_keys |= {"needs", "if", "outputs"}
        assert set(job) == expected_keys
        assert job["permissions"] == permissions
        if needs is not None:
            assert job["needs"] == needs
        assert job["runs-on"] == "ubuntu-24.04"
        assert job["timeout-minutes"] <= 10
        checkout, execute = job["steps"]
        assert re.fullmatch(r"actions/checkout@[0-9a-f]{40}", checkout["uses"])
        assert checkout["with"] == {"ref": DEFAULT_BRANCH, "persist-credentials": False}
        assert re.fullmatch(r"mikomiel/exactmerge@[0-9a-f]{40}", execute["uses"])
        assert execute["with"] == {"mode": mode, "token": "${{ github.token }}"}


def test_the_advance_job_keeps_the_app_key_away_from_pull_requests():
    job = workflow(EXACTMERGE)["jobs"]["advance"]
    assert set(job) == {"needs", "if", "runs-on", "timeout-minutes", "permissions", "environment", "steps"}
    assert job["needs"] == "merge"
    assert job["if"] == "!cancelled() && (needs.merge.result == 'success' || needs.merge.result == 'failure')"
    assert job["runs-on"] == "ubuntu-24.04"
    assert job["timeout-minutes"] <= 10
    assert job["permissions"] == ADVANCE_PERMISSIONS
    # Only the default branch can use this environment, which holds the key.
    assert job["environment"] == {"name": "exactmerge-advance", "deployment": False}
    checkout, token, execute = job["steps"]
    assert re.fullmatch(r"actions/checkout@[0-9a-f]{40}", checkout["uses"])
    assert checkout["with"] == {"ref": DEFAULT_BRANCH, "persist-credentials": False}
    assert re.fullmatch(r"actions/create-github-app-token@[0-9a-f]{40}", token["uses"])
    assert token["with"] == {
        "client-id": "${{ vars.ADVANCE_APP_CLIENT_ID }}",
        "private-key": "${{ secrets.ADVANCE_APP_PRIVATE_KEY }}",
        "permission-contents": "write",
        "permission-pull-requests": "write",
        "permission-actions": "read",
        "permission-checks": "read",
        "permission-issues": "read",
        "permission-statuses": "read",
    }
    assert re.fullmatch(r"mikomiel/exactmerge@[0-9a-f]{40}", execute["uses"])
    assert execute["with"] == {"mode": "advance", "token": "${{ steps.app-token.outputs.token }}"}


def test_the_exactmerge_jobs_run_one_commit():
    """They must apply the same rules. The pin itself is not written here."""
    jobs = workflow(EXACTMERGE)["jobs"]
    pins = {jobs[job]["steps"][-1]["uses"] for job in EXACTMERGE_JOBS}
    assert len(pins) == 1
    assert re.fullmatch(r"mikomiel/exactmerge@[0-9a-f]{40}", next(iter(pins)))


def test_every_workflow_that_wakes_exactmerge_exists():
    """GitHub ignores an unknown name in `workflow_run` without an error, so a rename would go unnoticed."""
    names = {yaml.safe_load(path.read_text())["name"] for path in (GITHUB / "workflows").glob("*.yml")}
    assert set(triggers(workflow(EXACTMERGE))["workflow_run"]["workflows"]) <= names


def test_the_release_call_needs_a_landed_merge():
    jobs = workflow(EXACTMERGE)["jobs"]
    assert jobs["merge"]["outputs"] == {"merged": "${{ steps.gate.outputs.merged }}"}
    assert jobs["merge"]["steps"][1]["id"] == "gate"
    assert jobs["release"] == {
        "needs": "merge",
        "if": "${{ !cancelled() && needs.merge.outputs.merged == 'true' }}",
        "uses": "./.github/workflows/release-please.yml",
        "secrets": "inherit",
        "permissions": {"contents": "write", "pull-requests": "write"},
    }


def test_the_relay_holds_no_permission_and_wakes_on_a_new_base():
    document = workflow("review-relay.yml")
    assert document["name"] == "review relay"
    assert triggers(document) == {
        "pull_request": {
            "branches": ["main"],
            "types": [
                "ready_for_review",
                "converted_to_draft",
                "closed",
                "edited",
            ],
        },
        "pull_request_review": {"types": ["submitted", "edited", "dismissed"]},
    }
    assert document["permissions"] == {}
    (job,) = document["jobs"].values()
    assert set(job) == {"if", "runs-on", "timeout-minutes", "steps"}
    assert job["if"] == (
        "github.event_name != 'pull_request' || github.event.action != 'edited' || github.event.changes.base"
    )
    assert job["steps"] == [{"run": 'echo "Pull request or review event received"'}]


def test_the_exactmerge_policy_is_exactly_the_intended_one():
    """Every value decides who can approve or what merges without a person, so a change here is deliberate."""
    assert tomllib.loads((GITHUB / "exactmerge.toml").read_text()) == {
        "repository": {
            "name": "mikomiel/advisory-radar",
            "base_branch": "main",
            "forge": "github",
        },
        "review": {
            "reviewer_id": 351676210,
            "reviewer_login": "ecomwizards-gandalf[bot]",
            "reviewer_type": "Bot",
            "require_app_approval": False,
            "required_checks": ["ci", "dependency-review"],
            "gate_context": "review",
            "review_workflow": "exactmerge.yml",
            "merge_workflow": "exactmerge.yml",
            "carry_unchanged_diff": False,
            "require_reviewed_head": True,
            "allow_clean_refresh": True,
            "human_approval_below": "write",
        },
        "paths": {
            "ordinary": [
                "README.md",
                "CHANGELOG.md",
                "CODE_OF_CONDUCT.md",
                "SECURITY.md",
                "docs/*.md",
                "docs/screenshots/*.png",
                "examples/config.yml",
                "examples/*/README.md",
                "examples/*/config.yml",
                "examples/*/watchlist.json",
                "src/advisory_radar/*.py",
                "src/advisory_radar/*.json",
                "src/advisory_radar/csaf_schema/*.json",
                "src/advisory_radar/csaf_schema/*.md",
                "tests/inventory_fixtures.py",
                "tests/test_applicability.py",
                "tests/test_benchmark_state.py",
                "tests/test_catalogue.py",
                "tests/test_config_forms.py",
                "tests/test_core.py",
                "tests/test_csaf.py",
                "tests/test_csaf_source.py",
                "tests/test_delivery.py",
                "tests/test_enrichment.py",
                "tests/test_examples.py",
                "tests/test_feeds.py",
                "tests/test_healthcheck.py",
                "tests/test_integrations.py",
                "tests/test_inventory.py",
                "tests/test_inventory_ui.py",
                "tests/test_messages.py",
                "tests/test_migrate.py",
                "tests/test_notifier_catalogue.py",
                "tests/test_nvd_key.py",
                "tests/test_pass_budget.py",
                "tests/test_pipeline.py",
                "tests/test_producer_to_ui.py",
                "tests/test_retention.py",
                "tests/test_routing.py",
                "tests/test_settings_overlay.py",
                "tests/test_source_admin.py",
                "tests/test_source_caching.py",
                "tests/test_thresholds.py",
                "tests/test_ui.py",
                "tests/test_updates.py",
                "tests/test_versions.py",
                "tests/test_watchlist.py",
                "tests/test_watchlist_admin.py",
                "tests/test_web.py",
                "tests/test_window_problems.py",
                "tests/features/test_*.py",
            ],
            "dependency_update_exemption": False,
        },
        "advance": {"enabled": True, "workflow": "exactmerge.yml", "include_sensitive": True},
    }


@pytest.mark.parametrize(
    ("path", "ordinary"),
    [
        ("tests/features/test_new.py", True),
        ("tests/test_core.py", True),
        ("examples/devops-stack/watchlist.json", True),
        ("tests/features/conftest.py", False),
        ("tests/features/deeper/test_new.py", False),
        ("tests/conftest.py", False),
        ("tests/test_new.py", False),
        ("tests/test_ci_hardening.py", False),
        ("tests/test_ci_secret_scan.py", False),
        ("tests/test_container_files.py", False),
        ("tests/test_e2e_workflow.py", False),
        ("tests/test_estate_guard.py", False),
        ("tests/test_exactmerge_workflows.py", False),
        ("tests/test_regressions.py", False),
        ("tests/test_storage.py", False),
        ("tests/test_workflow_pins.py", False),
        ("examples/devops-stack/docker-compose.yml", False),
        ("scripts/check_no_estate_identifiers.py", False),
        (".github/workflows/ci.yml", False),
        (".github/exactmerge.toml", False),
        ("Dockerfile", False),
        ("pyproject.toml", False),
    ],
)
def test_only_product_paths_merge_without_a_person(path, ordinary):
    """`*` stands for a part of one path segment, as in ExactMerge."""
    patterns = tomllib.loads((GITHUB / "exactmerge.toml").read_text())["paths"]["ordinary"]
    assert not any("**" in pattern for pattern in patterns)
    matches = [re.fullmatch(re.escape(pattern).replace(r"\*", "[^/]*"), path) for pattern in patterns]
    assert any(matches) is ordinary
