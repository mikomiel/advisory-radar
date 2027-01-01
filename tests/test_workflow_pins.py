"""Every action reference is a commit, and the release is the shared release actions.

A mutable tag is a supply-chain hole: the tag can be repointed without any commit here. The repository
setting that rejects mutable references enforces the same rule on the server, and this test fails first --
in review, before the merge. Dependabot keeps the pins current because each one carries its version in a
trailing comment, which is also what a person reads when the diff arrives.

The release assertions are structural rather than textual on purpose. The actions of mikomiel/exactmerge own
the release steps and test them there; what is left to get wrong here is the wiring: the trigger, the order of
the jobs and the permissions each one holds.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
# Anchored at the line: "statuses:" also contains "uses:", and a permission key is not an action reference.
USES = re.compile(r"^[ \t]*(?:-[ \t]*)?uses:[ \t]*(\S+)", re.M)
PINNED = re.compile(r"[^@\s]+@[0-9a-f]{40}")
RUNNER = re.compile(r"runs-on:[ \t]*([^\s#]+)")
# The release workflow changes to the new repository name directly after the rename.
SHARED = "mikomiel/merge-guard/actions/"


def workflow_paths() -> list[Path]:
    # GitHub accepts both extensions, so a new workflow must not be able to slip past these checks.
    return sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))


def workflow_texts() -> list[tuple[str, str]]:
    return [(path.name, path.read_text()) for path in workflow_paths()]


def release() -> dict:
    return yaml.safe_load((WORKFLOWS / "release.yml").read_text())


def test_every_action_reference_is_a_pinned_commit():
    for name, text in workflow_texts():
        for match in USES.finditer(text):
            reference = match.group(1)
            if reference.startswith("./"):
                # A reusable workflow in this repository runs the default-branch file the caller
                # already trusts, so it has no release to pin; name the only one allowed. The other
                # local reference is the engine that a gate workflow checks out at a pinned commit.
                local = "./.exactmerge" if name.startswith("exactmerge-") else "./.github/workflows/release-please.yml"
                assert reference in {local, "./.github/workflows/release-please.yml"}, f"{name}: {reference}"
                continue
            assert PINNED.fullmatch(reference), f"{name}: {reference} is a mutable reference"
            line = text[match.start() : text.index("\n", match.start())]
            assert re.search(r"#\s*v\d", line), f"{name}: {reference} is pinned without its version comment"


def test_the_release_workflow_is_called_only_when_the_merge_landed():
    """`workflow_run` fires on every completion of the sweep, merged or not.

    The sweep completes on a schedule and after every gate pass, so observing its completion cost one
    release run per completion rather than per merge. The merge job reports whether it landed a pull
    request and the release workflow is called from that result.
    """
    merge = yaml.safe_load((WORKFLOWS / "exactmerge-merge.yml").read_text())
    job = merge["jobs"]["merge"]
    assert job["outputs"] == {"merged": "${{ steps.gate.outputs.merged }}"}
    step = next(item for item in job["steps"] if item.get("id") == "gate")
    assert step["uses"] == "./.exactmerge"
    assert step["with"] == {"mode": "merge", "token": "${{ github.token }}"}

    release_job = merge["jobs"]["release"]
    assert release_job["needs"] == "merge"
    # The output alone decides; !cancelled() keeps a landed merge releasable after a later failure.
    assert release_job["if"] == "${{ !cancelled() && needs.merge.outputs.merged == 'true' }}"
    assert release_job["uses"] == "./.github/workflows/release-please.yml"
    assert release_job["secrets"] == "inherit"
    assert release_job["permissions"] == {"contents": "write", "pull-requests": "write"}

    release_please = yaml.safe_load((WORKFLOWS / "release-please.yml").read_text())
    declared = release_please.get("on", release_please.get(True))
    assert declared["push"] == {"branches": ["main"]}
    assert "workflow_call" in declared
    assert "workflow_dispatch" in declared
    assert "workflow_run" not in declared


def test_every_job_runs_on_a_pinned_os_release():
    # A label, not an immutable image: GitHub still updates the image behind ubuntu-24.04. It just cannot
    # move to another release without a commit here, which is what ubuntu-latest allows.
    for name, text in workflow_texts():
        for label in RUNNER.findall(text):
            assert label == "ubuntu-24.04", f"{name}: {label} can move to another release without a commit"


def test_a_release_starts_only_from_a_version_tag_or_by_hand_on_one():
    document = release()
    declared = document.get("on", document.get(True))
    assert declared == {"push": {"tags": ["v*.*.*"]}, "workflow_dispatch": None}


def test_the_release_is_the_shared_actions_at_one_commit():
    document = release()
    steps = {
        name: [str(step.get("uses", "")).partition("@") for step in job["steps"]]
        for name, job in document["jobs"].items()
    }
    # One action and nothing else in each job: a `run:` step has no `uses` and would show up here as "".
    assert {name: [action for action, _, _ in used] for name, used in steps.items()} == {
        "verify": [f"{SHARED}release-verify"],
        "image": [f"{SHARED}release-image"],
        "finalize": [f"{SHARED}release-finalize"],
    }
    assert len({commit for used in steps.values() for _, _, commit in used}) == 1, "one ExactMerge release, not a mix"
    assert "secrets" not in str(document), "the release needs no secret beyond the job token"


def test_the_release_jobs_run_in_order():
    jobs = release()["jobs"]
    assert jobs["image"]["needs"] == "verify"
    # The GitHub Release becomes visible last, so it waits for the image.
    assert jobs["finalize"]["needs"] == ["verify", "image"]
    assert jobs["finalize"]["steps"][0]["with"] == {"files": "false"}
    # No job may run after a failed one.
    assert not [name for name, job in jobs.items() if "if" in job]


def test_each_release_job_holds_only_the_permissions_it_needs():
    document = release()
    assert document["permissions"] == {}
    assert {name: job["permissions"] for name, job in document["jobs"].items()} == {
        "verify": {"contents": "read"},
        "image": {"contents": "read", "packages": "write", "id-token": "write", "attestations": "write"},
        "finalize": {"contents": "write"},
    }


def test_release_please_leaves_a_draft_with_its_tag_for_the_release_to_publish():
    config = json.loads((WORKFLOWS.parents[1] / "release-please-config.json").read_text())
    assert config["draft"] is True, "a published release would be visible before the image exists"
    assert config["force-tag-creation"] is True, "a draft creates no tag by itself, so nothing would start"
    assert config["include-component-in-tag"] is False, "release.yml accepts only vX.Y.Z"


def test_the_merge_workflow_may_close_the_issues_its_body_names():
    """GitHub closes a linked issue only for the identity that merges with `issues: write`.

    Without the scope the auto-close is skipped silently and the tracking issue stays open until
    someone notices -- measured on ExactMerge, where human merges closed their issue one second
    after the merge and bot merges did not (mikomiel/exactmerge#62).
    """
    merge = yaml.safe_load((WORKFLOWS / "exactmerge-merge.yml").read_text())
    # A job-level mapping replaces the workflow-level one rather than merging with it, so it is the
    # effective grant; asserting only the workflow mapping would miss an override on the merge job.
    effective = merge["jobs"]["merge"].get("permissions", merge["permissions"])
    assert effective.get("issues") == "write"
