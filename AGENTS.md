# lambda-sca

Offline software composition analysis for AWS Lambda function and layer
archives. Go, one static binary, Syft and Grype linked as libraries,
Apache-2.0. Released as 0.x.

Read [README.md](README.md) for behaviour, [PLAN.md](PLAN.md) for the design,
and [docs/adr](docs/adr) for decisions. A change that reverses an ADR comes
with a new ADR that supersedes it; a change that refines one amends it with
a dated note.

## Architecture

A scan runs `input` → `archive` → `catalog` + `blindspot` → `resolve` →
`match` → `vex` → `report`, wired together in `internal/app`.

- `internal/input`: the function archive, ordered layers with display names,
  and the runtime id.
- `internal/archive`: the only package that opens archives. Every limit in
  ADR-0006, extraction through `os.Root`, nested archives inspected without
  extraction. No other package reads archive content, and Syft only ever
  sees a directory `internal/archive` extracted.
- `internal/scan`: extracts and catalogs each origin on its own (ADR-0007).
- `internal/catalog/syftcat`: the Syft adapter. Which catalogers run is
  ADR-0021; every network option is off.
- `internal/blindspot`: detectors for content no cataloger sees into
  (ADR-0009). Files a cataloger attributed to a versioned package are owned,
  not blind spots.
- `internal/runtime`: the runtime model as data (`model.json`), every root
  and rule with a citation (ADR-0008). Where no rule decides, the answer is
  `ambiguous`; never a plausible guess. A wrong `loaded` or `shadowed` label
  is the worst error this tool can make.
- `internal/resolve`: labels each package copy loaded, shadowed, ambiguous
  or not-modelled.
- `internal/match`: the Grype adapter. `internal/db`: database status,
  update and import (ADR-0011).
- `internal/report`: the findings model and the table, JSON (ADR-0013) and
  SARIF (ADR-0014) presenters. No engine imports.
- `internal/cli`: commands, flags and exit codes (ADR-0016), reached through
  a `Backend` interface so it is tested without engines.

## Exit codes

0 complete and nothing at `--fail-on`; 1 a loaded or ambiguous finding at or
above `--fail-on` (default high); 2 usage error; 3 incomplete (an uncovered
blind spot); 4 input rejected (unsafe archive, unknown runtime, missing or
malformed input file); 5 database missing or stale; 10 internal error. The
lowest non-zero code wins. Shadowed copies and VEX `not_affected`/`fixed`
findings never gate.

## Checks

Run before every push, exactly as CI does (CONTRIBUTING.md):

```sh
gofmt -l .
go mod tidy -diff
go vet ./...
go test -race ./...
golangci-lint run ./...   # the version pinned in .github/workflows/ci.yml
actionlint                # when .github/workflows changes
```

- Required checks need no network beyond Go module download. A test that
  needs the real database, a real toolchain or AWS belongs in `evaluate.yml`.
- Tests that scan call `nettest.Deny(t)`; CI repeats the end-to-end scan in a
  network namespace with no interfaces.
- Golden files: `go test ./internal/report ./internal/app -update-golden`
  rewrites them. Review every golden diff as a behaviour change. CI fails if
  a test run leaves one modified.
- Fixtures come from `internal/fixturegen` at test time (ZIPs, tarballs and
  minimal executables). Never commit a malicious archive.
- A fix comes with a test that fails without it.

## Contributor workflow

- Branch from fresh `origin/main`; never commit on `main`.
- One logical change per commit, imperative subject under 72 characters, the
  why in the body, no Conventional Commits prefixes.
- Every commit is signed and carries a DCO `Signed-off-by` (the `dco` CI job
  checks the trailer). No AI attribution in commits, PRs or code.
- Changes go through a pull request and are squash-merged once `ci-ok` is
  green on the current head. User-visible changes get a `CHANGELOG.md` entry.
- Maintainer procedures (merging, Renovate, releases): `docs/MAINTAINING.md`.

## Dependencies

Every dependency is pinned where Renovate can see it, and the update policy
is the table in CONTRIBUTING.md, kept in step with `renovate.json`. Syft and
Grype move together and are never merged automatically (ADR-0005).
