"""Every action reference is a commit, and the release is the shared release actions.

A mutable tag is a supply-chain hole: the tag can be repointed without any commit here. The repository
setting that rejects mutable references enforces the same rule on the server, and this test fails first --
in review, before the merge. Dependabot keeps the pins current because each one carries its version in a
trailing comment, which is also what a person reads when the diff arrives.

The release assertions are structural rather than textual on purpose. The actions of mikomiel/merge-guard own
the release steps and test them there; what is left to get wrong here is the wiring: the trigger, the order of
the jobs and the permissions each one holds.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
# Anchored at the line: "statuses:" also contains "uses:", and a permission key is not an action reference.
USES = re.compile(r"^[ \t]*(?:-[ \t]*)?uses:[ \t]*(\S+)", re.M)
PINNED = re.compile(r"[^@\s]+@[0-9a-f]{40}")
RUNNER = re.compile(r"runs-on:[ \t]*([^\s#]+)")
SHARED = "mikomiel/merge-guard/actions/"


def workflow_paths() -> list[Path]:
    # GitHub accepts both extensions, so a new workflow must not be able to slip past these checks.
    return sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))


def workflow_texts() -> list[tuple[str, str]]:
    return [(path.name, path.read_text()) for path in workflow_paths()]


def release() -> dict:
    return yaml.safe_load((WORKFLOWS / "release.yml").read_text())


def merge_script():
    spec = importlib.util.spec_from_file_location("automerge_loop", SCRIPTS / "automerge_loop.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_action_reference_is_a_pinned_commit():
    for name, text in workflow_texts():
        for match in USES.finditer(text):
            reference = match.group(1)
            if reference.startswith("./"):
                # A reusable workflow in this repository runs the default-branch file the caller
                # already trusts, so it has no release to pin; name the only one allowed.
                assert reference == "./.github/workflows/release-please.yml", f"{name}: {reference}"
                continue
            assert PINNED.fullmatch(reference), f"{name}: {reference} is a mutable reference"
            line = text[match.start() : text.index("\n", match.start())]
            assert re.search(r"#\s*v\d", line), f"{name}: {reference} is pinned without its version comment"


def test_the_release_workflow_is_called_only_when_the_merge_landed():
    """`workflow_run` fires on every completion of the sweep, merged or not.

    The sweep completes on a schedule and after every gate or CI pass, so observing its completion
    cost one release run per completion rather than per merge. The merge step now reports whether
    it landed a pull request and the release workflow is called from that result.
    """
    merge = yaml.safe_load((WORKFLOWS / "automerge.yml").read_text())
    job = merge["jobs"]["merge"]
    assert job["outputs"] == {"merged": "${{ steps.merge.outputs.merged }}"}
    step = next(item for item in job["steps"] if item.get("id") == "merge")
    # The script owns the outcome, and the order of its writes matters: a default before the queue is read, the true at
    # the merge itself, so that a later candidate's failure cannot lose a landed merge, and neither can the branch
    # cleanup or the comment. tests/test_automerge_loop.py runs the script and pins that order. The step is nothing
    # but the call, so a second inline loop cannot grow back beside the tested one.
    assert step["run"].strip() == "python3 scripts/automerge_loop.py"
    assert (SCRIPTS / "automerge_loop.py").is_file()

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


def test_the_merge_step_provides_every_setting_the_script_reads():
    """The script ends the run when a setting is missing, so a renamed variable would turn every sweep red.

    ``GH_TOKEN`` is not read by the script itself; ``gh`` and the branch cleanup it starts read it from the environment.
    """
    merge = yaml.safe_load((WORKFLOWS / "automerge.yml").read_text())
    job = merge["jobs"]["merge"]
    step = next(item for item in job["steps"] if item.get("id") == "merge")
    provided = {**merge.get("env", {}), **job.get("env", {}), **step.get("env", {})}
    needed = {"GH_TOKEN", *merge_script().SETTINGS.values()}
    assert needed <= provided.keys(), f"the merge step does not provide {sorted(needed - provided.keys())}"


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
    assert len({commit for used in steps.values() for _, _, commit in used}) == 1, "one merge-guard release, not a mix"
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
    someone notices -- measured on merge-guard, where human merges closed their issue one second
    after the merge and bot merges did not (mikomiel/merge-guard#62).
    """
    merge = yaml.safe_load((WORKFLOWS / "automerge.yml").read_text())
    # A job-level mapping replaces the workflow-level one rather than merging with it, so it is the
    # effective grant; asserting only the workflow mapping would miss an override on the merge job.
    effective = merge["jobs"]["merge"].get("permissions", merge["permissions"])
    assert effective.get("issues") == "write"
