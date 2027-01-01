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
EXACTMERGE = {
    "exactmerge-review.yml": "gate",
    "exactmerge-merge.yml": "merge",
    "exactmerge-advance.yml": "advance",
}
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
    for name, job_id in EXACTMERGE.items():
        if job_id == "merge":
            assert workflow(name)["jobs"][job_id]["if"] == (
                "github.event_name != 'workflow_run' || github.event.workflow_run.event != 'schedule'"
            ), name
        elif job_id == "gate":
            assert "if" not in workflow(name)["jobs"][job_id], name


def engine_commit(checkout: dict, execute: dict) -> str:
    """Return the commit of the ExactMerge checkout that the next step runs.

    GitHub does not redirect `uses:` after a repository rename, but it redirects a checkout. So the gate checks out the
    engine, and it works before and after the rename.
    """
    assert re.fullmatch(r"actions/checkout@[0-9a-f]{40}", checkout["uses"])
    settings = dict(checkout["with"])
    commit = settings.pop("ref")
    assert re.fullmatch(r"[0-9a-f]{40}", commit)
    assert settings == {"repository": "mikomiel/merge-guard", "path": ".exactmerge", "persist-credentials": False}
    assert execute["uses"] == "./.exactmerge"
    return commit


@pytest.mark.parametrize(
    ("name", "job_id", "mode", "sources", "permissions", "cron"),
    [
        ("exactmerge-review.yml", "gate", "review", ["ci", "e2e", "review relay"], REVIEW, "7 * * * *"),
        ("exactmerge-merge.yml", "merge", "merge", ["exactmerge review"], MERGE, "17,47 * * * *"),
    ],
)
def test_exactmerge_runs_only_from_the_default_branch_and_a_full_pin(name, job_id, mode, sources, permissions, cron):
    document = workflow(name)
    assert sorted(triggers(document)) == ["schedule", "workflow_run"]
    assert triggers(document)["workflow_run"] == {"workflows": sources, "types": ["completed"]}
    assert triggers(document)["schedule"] == [{"cron": cron}]
    assert set(document) - {True, "on"} == {"name", "permissions", "concurrency", "jobs"}
    assert document["permissions"] == permissions
    assert document["concurrency"]["cancel-in-progress"] is False
    assert set(document["jobs"]) == {job_id} | ({"release"} if mode == "merge" else set())
    job = document["jobs"][job_id]
    assert set(job) == {"runs-on", "timeout-minutes", "steps"} | ({"if", "outputs"} if mode == "merge" else set())
    assert job["runs-on"] == "ubuntu-24.04"
    assert job["timeout-minutes"] <= 10
    checkout, engine, execute = job["steps"]
    assert re.fullmatch(r"actions/checkout@[0-9a-f]{40}", checkout["uses"])
    assert checkout["with"] == {"ref": DEFAULT_BRANCH, "persist-credentials": False}
    assert engine_commit(engine, execute)
    assert execute["with"] == {"mode": mode, "token": "${{ github.token }}"}


def test_the_advance_workflow_keeps_the_app_key_away_from_pull_requests():
    document = workflow("exactmerge-advance.yml")
    assert triggers(document) == {
        "workflow_run": {"workflows": ["exactmerge merge"], "types": ["completed"]},
        "schedule": [{"cron": "37 * * * *"}],
    }
    assert document["permissions"] == {"contents": "read"}
    assert document["concurrency"]["cancel-in-progress"] is False
    (job,) = document["jobs"].values()
    assert set(job) == {"if", "runs-on", "timeout-minutes", "environment", "steps"}
    assert job["if"] == "github.event_name != 'workflow_run' || github.event.workflow_run.conclusion != 'skipped'"
    # Only the default branch can use this environment, which holds the key.
    assert job["environment"] == {"name": "exactmerge-advance", "deployment": False}
    checkout, token, engine, execute = job["steps"]
    assert engine_commit(engine, execute)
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
    assert execute["with"] == {"mode": "advance", "token": "${{ steps.app-token.outputs.token }}"}


def test_every_exactmerge_reference_is_one_commit():
    """Dependabot updates `uses:` but not the engine checkout of the gate, so a partial update must fail here."""
    commits = {engine_commit(*workflow(name)["jobs"][job]["steps"][-2:]) for name, job in EXACTMERGE.items()}
    shared = re.compile(r"uses: mikomiel/(?:exactmerge|merge-guard)[^@\s]*@(\S+)")
    for name in ("release.yml", "fork-scan.yml"):
        found = set(shared.findall((GITHUB / "workflows" / name).read_text()))
        assert found, name
        commits |= found
    assert len(commits) == 1


def test_every_workflow_that_wakes_exactmerge_exists():
    """GitHub ignores an unknown name in `workflow_run` without an error, so a rename would go unnoticed."""
    names = {yaml.safe_load(path.read_text())["name"] for path in (GITHUB / "workflows").glob("*.yml")}
    for name in EXACTMERGE:
        assert set(triggers(workflow(name))["workflow_run"]["workflows"]) <= names


def test_the_release_call_needs_a_landed_merge():
    jobs = workflow("exactmerge-merge.yml")["jobs"]
    assert jobs["merge"]["outputs"] == {"merged": "${{ steps.gate.outputs.merged }}"}
    assert jobs["merge"]["steps"][-1]["id"] == "gate"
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
            "review_workflow": "exactmerge-review.yml",
            "merge_workflow": "exactmerge-merge.yml",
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
        "advance": {"enabled": True, "include_sensitive": True},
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
