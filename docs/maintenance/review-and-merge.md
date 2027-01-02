# Review and merge automation

This page owns the detailed merge policy. [CONTRIBUTING.md](../../CONTRIBUTING.md)
is the contributor-facing summary; the README links here instead of repeating
the policy.

The repository uses the pinned `mikomiel/exactmerge` GitHub action for review and merge automation.
One short workflow calls it from the default branch: `.github/workflows/exactmerge.yml`
runs `gate` to publish the required `review` status, `merge` to merge at most
one eligible pull request per run, `release` when a merge lands, and `advance` to update one
approved pull request of this repository that is behind `main`, so that its checks run again. The policy lives in [`.github/exactmerge.toml`](../../.github/exactmerge.toml).

- Every approval, also one from a maintainer, must end with the line `Reviewed-Head: <full head SHA>` and must
  not be edited later. A new head needs a new approval, and so does a change of the base branch.
- No pull request is exempt from the review. A dependency update and the release pull request need an approval too.
- The policy lists the ordinary paths. A person merges every other path, also `LICENSE` and `.gitignore`.
- Put a new product test into `tests/features/`. A new file directly in `tests/` waits for a person, because the
  tests of the CI, the merge policy, the containers and the scripts are there.
- Every pull request targets `main`. The review and the branch protection cover only `main`, so nothing checks
  a merge into another branch. A change that needs an open pull request waits until that one is on `main`.
- A person merges every pull request from a fork, whatever it changes. If its author has no verified write
  access, a person with write access also approves the same head after the reviewer did
  (`human_approval_below`). Earlier merged pull requests give no trust.

`main` is protected by **three required status checks** — `ci`, `review`
and `dependency-review` — all strict (require the branch to be up to date).
`review` is not a workflow that runs tests — it is the review itself, published
as a status by `exactmerge`:

- `exactmerge` runs only from the default branch, on `workflow_run` completions of `ci`,
  `e2e` and `review relay`, and on an hourly schedule as a backstop. Its `merge` job runs
  after `gate` completes (even if `gate` exited 1), calls `release-please` only when
  it lands a merge, and then runs `advance`.
- `review relay` is a no-op workflow with no permissions that listens for `pull_request_review`
  events and PR transitions (`ready_for_review`, `converted_to_draft`, `closed`, `edited`). A
  workflow triggered directly by those events would run the head's copy, so the relay's
  completion wakes the default-branch `exactmerge` instead.
- The reviewer is the Gandalf GitHub App, which posts its review through the
  `external_github_review` route; a review is requested, not spawned — the gate enforces a
  review, it does not write one. The policy's `require_app_approval` setting and the
  `Reviewed-Head:` line decide which approvals count.

To enable the required checks on a copy of this repository
(`contexts` replaces the whole list, so name all three):

```
echo '{"strict": true, "contexts": ["ci", "review", "dependency-review"]}' \
  | gh api -X PATCH repos/<owner>/<repo>/branches/main/protection/required_status_checks --input -
```

Merge a change to `.github/` *before* adding `review`, or the gate cannot run and every
pull request is blocked by a check that does not exist yet.

## Secret scan

The `ci` job scans with a pinned gitleaks binary. It checks out with `fetch-depth: 0` and proves
the event's complete commit range before the scanner runs: `base..head` for a pull request,
`before..HEAD` for a push, and `--all` for a new branch or any other event. A missing base
commit, a base that is not an ancestor of the head, or an empty range fails the job — it never
falls back to a smaller scan, and it prints the range and its commit count. Before the real
scan, a self-test in a throwaway repository adds a synthetic token in one commit and removes it
in the next; the job fails unless the scanner finds it, so a scanner that cannot see history
cannot report a clean range.

What a green scan means, exactly: **post-push detection**. The commits are already on the remote
when `ci` runs, so the result says the proven range contained no secret the scanner detects. It
is not prevention: once a secret is pushed it is exposed, and a later commit that deletes it
does not undo the exposure — the credential must be revoked. Prevention is pre-push and belongs
to the contributor: never commit a secret, and scan locally before pushing. This policy alleges
no historical leak; it closes the gap between what the job claimed to cover and what a
one-commit checkout could see.

## Estate identifier guard

`scripts/check_no_estate_identifiers.py` (the `ci` step "No internal identifiers") fails closed. It
matches every path in the git index and the content of every blob the index names, read with
`git cat-file --batch`, so a symlink's target and a file that cannot be read on the runner are scanned
like any other. Every blob is decoded leniently as UTF-8, so a file that is not UTF-8 is still matched,
and so are ASCII text next to a stray NUL byte and the raw ASCII inside image data: a NUL byte does not
make a blob binary. A blob that holds a NUL byte is also read as text in UTF-16 and UTF-32: every ASCII
character of such text is written with NUL bytes, and a Windows tool saves a file that way, with or
without a byte order mark. Those are four more readings, one per encoding and byte order, each from the
first byte, and a reading that is wrong for the blob matches nothing. A blob without a NUL byte cannot
hold an ASCII identifier in a wide encoding. Two inputs are reported clean and are known limits: an
identifier that a NUL byte splits, which no reading joins again, and UTF-32 text that follows a prefix
of one to three bytes, which only some of the readings realign. The suffix decides nothing: an `.svg`
is text, and image data is read like text, so a binary file fails only when its bytes spell an
identifier. One file is skipped for its content only, `scripts/check_no_estate_identifiers.py`, because
its text lists the patterns; its path name is still matched. The lock file and `.gitleaks.toml` are read
like any other file: a lock generated against a private index names that index in every package entry it
resolved there. A git error, an object that cannot be read, output that does not parse, or an empty index
ends the run with status 2 and the reason, never with `OK`; status 1 means identifiers were found.

The scan reads the index, not the work tree. An edit that is not staged and a file that is not added are
not scanned, so stage a change before a local run. CI checks out a tree in which everything is tracked,
so the limit does not apply there.

## Release tags

`release-please` opens the release pull request. Merging it creates the `vX.Y.Z` tag and a draft GitHub
Release, and the tag starts `.github/workflows/release.yml`. The workflow uses the shared release actions of
`mikomiel/exactmerge`, which own the steps and their checks:

- A tag must be exactly `vMAJOR.MINOR.PATCH`, so a pre-release tag is refused. Its commit must be on `main`,
  its version must match `.release-please-manifest.json` and `pyproject.toml` at that commit, and the tag
  must still be at the commit that started the run.
- `latest` goes only to the highest tag that is a release of `main`, compared as versions. A stray higher tag
  that is not one does not hold it back. The workflow decides this immediately before it tags the image, so a
  slow or repeated run of an older release does not move `latest` back.
- The image gets its tags only after it is attested and both platforms can be pulled without an account.
- The GitHub Release is published last.

The checks run in the workflow of the tagged commit. They make a wrong tag fail instead of publish, but they
do not stop a person with write access. Repository settings add to them. They are not visible in the source,
and `finalize` fails when the published release is not immutable, so immutable releases must be on.

1. **A tag ruleset for `v*`.** It blocks moving and deleting `v*` tags. It does not restrict creation.
2. **`RELEASE_PLEASE_TOKEN` in an environment restricted to `main`.** This is an owner action that this
   source neither verifies nor applies. The `release-please` job reads the token as
   `secrets.RELEASE_PLEASE_TOKEN`, a plain secret, so a workflow file on any branch that a writer can push
   can ask for it. Create a deployment environment whose deployment branches are limited to `main`, move the
   secret there, and only then add `environment:` to that job in `.github/workflows/release-please.yml`.
   Adding `environment:` first is wrong: GitHub creates a missing environment on first reference, with no
   protection, so the job would keep working while protecting nothing. The job carries no `environment:`
   today, on purpose.

## CI container checks

The `ci` job checks more than the Python code. `docker compose config -q` runs against a scratch copy
of `docker-compose.yml` with an empty `.env`, so a broken compose file fails the job without starting
anything. The image is then built and started, and asked for `/healthz`. This job does not start the
shipped compose file or the Podman quadlet under `deploy/podman/`.

Both ruff steps run with `--no-respect-gitignore`. By default ruff skips what a `.gitignore` or an
`.ignore` file lists, in any directory and for a tracked file as well, so a new `.gitignore` under
`src/` that names a module would hide it from the lint and from the format check without touching a
path outside the merge policy's ordinary list. The flag makes ruff read every file under the root; its
default excludes still keep `.venv` and `.git` out. A local run without the flag skips those files too,
so it can pass where CI fails.

Every job carries a `timeout-minutes`, so a hung step cannot hold a runner for the default six hours.
[`tests/test_ci_hardening.py`](../../tests/test_ci_hardening.py) pins that, the ruff flag, the exact
`hatchling` pin, the `setup-uv` version in the same line as the Dockerfile's builder, and Dependabot's
coverage of `uv`, `github-actions`, `docker` and `docker-compose`.
