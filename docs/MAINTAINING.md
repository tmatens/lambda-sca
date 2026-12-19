# Maintaining lambda-sca

The maintainer's side of the workflow in [CONTRIBUTING.md](../CONTRIBUTING.md)
and [AGENTS.md](../AGENTS.md).

## Merging

- `main` is protected by the `main protection` ruleset: changes arrive by
  pull request only, squash merge only, linear history, no force pushes or
  deletion, and the `ci-ok` check must pass. `ci-ok` succeeds only when every
  job in `ci.yml` succeeded or was skipped, so a new job is added to its
  `needs:` list and nothing else changes in the ruleset.
- Before merging, confirm the green `ci-ok` ran on the pull request's current
  head commit, not an earlier one. `evaluate` (`differential`) is not
  required: it needs the network and takes up to 90 minutes. Read it for
  pull requests that change matching, cataloging or resolution.
- Auto-merge is enabled. Arming it on a pull request you have reviewed
  (`gh pr merge --auto --squash`) merges it when `ci-ok` passes.
- Head branches are deleted on merge.
- CI caches Go builds per job, saved only by runs on `main`
  (`ci.yml`). A pull request opened while `main`'s run is still going
  starts cold and takes about four times as long; later ones are warm.
- A pull request that changes a golden file changes behaviour: read the
  golden diff as the change, not as noise.
- Approving a pull request, merging someone else's, and approving CI for a
  first-time contributor's fork are each a separate decision; read the diff
  before approving a fork's CI run, because that is when its code executes.

## Dependency updates

Renovate opens pull requests on the policy in CONTRIBUTING.md
(`renovate.json`). GitHub Actions minor, patch and digest updates merge
themselves once CI passes. The rest wait for a person:

- **Syft and Grype** (grouped as "anchore engines", ADR-0005): check the
  golden-file diff and run `evaluate` (workflow dispatch) on the branch.
  The same group moves `GRYPE_VERSION` in `evaluate.yml`, so the evaluation
  compares against the Grype release being linked; check that it did. An engine update
  that remediates an advisory lambda-sca can reach is followed by a release.
- **The Go directive**: it raises the minimum Go for every contributor.
- **Workflow tool versions** (golangci-lint, actionlint): a new linter
  version can fail on unchanged code; fix the findings in the same pull
  request.

## Releasing

Releases follow ADR-0017 and `.github/workflows/release.yml`:

1. Move the `[Unreleased]` section of `CHANGELOG.md` under the new version
   and date, by pull request.
2. From an up-to-date `main`, create and push a signed tag:
   `git tag -s vX.Y.Z -m "lambda-sca vX.Y.Z" && git push origin vX.Y.Z`.
3. The release workflow builds static binaries for linux and darwin on amd64
   and arm64, twice each to prove they are reproducible, generates SBOMs,
   and records provenance and SBOM attestations.
4. Approve the `release` environment, which requires the maintainer's
   review and deploys only `v*` tags. Then check the draft GitHub release
   the workflow creates and publish it: nothing is public until it is
   published.
5. Verify the published binaries as a user would, following
   [verifying-releases.md](verifying-releases.md).

`workflow_dispatch` on `release.yml` runs the same build as a snapshot, with
no attestations or publishing, to test the pipeline without a tag.

## Vulnerability reports

Reports arrive through GitHub private vulnerability reporting
([SECURITY.md](../.github/SECURITY.md)). Fix them in a temporary private fork,
release, verify the released artifacts, then publish the advisory.
