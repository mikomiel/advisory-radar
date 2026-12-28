"""The wiring of merge-guard: who may start it, what it may do, and the switch to it.

merge-guard owns the rules and tests them. What is left to get wrong here is the wiring, so these assertions read the
effective YAML of the four workflows. Remove the switch assertions together with the previous workflows.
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
MERGE_GUARD = {"merge-guard-review.yml": "gate", "merge-guard-merge.yml": "merge"}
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


def test_the_switch_lets_exactly_one_gate_and_one_merger_run():
    assert workflow("review-gate.yml")["jobs"]["gate"]["if"] == "vars.MERGE_GUARD_ACTIVE != 'true'"
    assert workflow("automerge.yml")["jobs"]["merge"]["if"] == "vars.MERGE_GUARD_ACTIVE != 'true'"
    assert workflow("merge-guard-review.yml")["jobs"]["gate"]["if"] == "vars.MERGE_GUARD_ACTIVE == 'true'"
    assert workflow("merge-guard-merge.yml")["jobs"]["merge"]["if"] == "vars.MERGE_GUARD_ACTIVE == 'true'"


@pytest.mark.parametrize(
    ("name", "job_id", "mode", "sources", "permissions", "cron"),
    [
        ("merge-guard-review.yml", "gate", "review", ["ci", "e2e", "review relay"], REVIEW, "*/5 * * * *"),
        ("merge-guard-merge.yml", "merge", "merge", ["merge-guard review"], MERGE, "17,47 * * * *"),
    ],
)
def test_merge_guard_runs_only_from_the_default_branch_and_a_full_pin(name, job_id, mode, sources, permissions, cron):
    document = workflow(name)
    assert sorted(triggers(document)) == ["schedule", "workflow_run"]
    assert triggers(document)["workflow_run"] == {"workflows": sources, "types": ["completed"]}
    assert triggers(document)["schedule"] == [{"cron": cron}]
    assert set(document) - {True, "on"} == {"name", "permissions", "concurrency", "jobs"}
    assert document["permissions"] == permissions
    assert document["concurrency"]["cancel-in-progress"] is False
    assert set(document["jobs"]) == {job_id} | ({"release"} if mode == "merge" else set())
    job = document["jobs"][job_id]
    assert set(job) == {"if", "runs-on", "timeout-minutes", "steps"} | ({"outputs"} if mode == "merge" else set())
    assert job["runs-on"] == "ubuntu-24.04"
    assert job["timeout-minutes"] <= 10
    checkout, execute = job["steps"]
    assert re.fullmatch(r"actions/checkout@[0-9a-f]{40}", checkout["uses"])
    assert checkout["with"] == {"ref": DEFAULT_BRANCH, "persist-credentials": False}
    assert re.fullmatch(r"mikomiel/merge-guard@[0-9a-f]{40}", execute["uses"])
    assert execute["with"] == {"mode": mode, "token": "${{ github.token }}"}


def test_both_merge_guard_workflows_run_one_commit():
    """The gate and the merger must apply the same rules. The pin itself is not written here."""
    pins = {workflow(name)["jobs"][job]["steps"][1]["uses"] for name, job in MERGE_GUARD.items()}
    assert len(pins) == 1


def test_every_workflow_that_wakes_merge_guard_exists():
    """GitHub ignores an unknown name in `workflow_run` without an error, so a rename would go unnoticed."""
    names = {yaml.safe_load(path.read_text())["name"] for path in (GITHUB / "workflows").glob("*.yml")}
    for name in MERGE_GUARD:
        assert set(triggers(workflow(name))["workflow_run"]["workflows"]) <= names


def test_the_release_call_needs_a_landed_merge():
    jobs = workflow("merge-guard-merge.yml")["jobs"]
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
                "opened",
                "reopened",
                "synchronize",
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


def test_the_merge_guard_policy_is_exactly_the_intended_one():
    """Every value decides who can approve or what merges without a person, so a change here is deliberate."""
    assert tomllib.loads((GITHUB / "merge-guard.toml").read_text()) == {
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
            "review_workflow": "merge-guard-review.yml",
            "merge_workflow": "merge-guard-merge.yml",
            "carry_unchanged_diff": False,
            "require_reviewed_head": True,
        },
        "paths": {
            "ordinary": [
                "README.md",
                "CHANGELOG.md",
                "CODE_OF_CONDUCT.md",
                "CONTRIBUTING.md",
                "SECURITY.md",
                "docs/*.md",
                "docs/screenshots/*.png",
                "examples/config.yml",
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
                "tests/test_regressions.py",
                "tests/test_retention.py",
                "tests/test_routing.py",
                "tests/test_settings_overlay.py",
                "tests/test_smoke.py",
                "tests/test_source_admin.py",
                "tests/test_source_caching.py",
                "tests/test_storage.py",
                "tests/test_thresholds.py",
                "tests/test_ui.py",
                "tests/test_versions.py",
                "tests/test_watchlist.py",
                "tests/test_watchlist_admin.py",
                "tests/test_web.py",
                "tests/test_window_problems.py",
            ],
            "dependency_update_exemption": False,
        },
    }
