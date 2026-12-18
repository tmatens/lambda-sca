# 0012. Test determinism

- Status: accepted
- Date: 2026-12-18

## Context

The real vulnerability database changes daily, is several gigabytes, and
needs the network. Real Lambda artifacts change whenever an upstream package
is released. Required checks that depend on either fail for reasons
unrelated to the change under test.

## Decision

- Required checks use a test database that `internal/dbtest` builds with
  Grype's `testdb.BuildFromFlatFileDir` from checked-in advisory records
  (`internal/match/testdata/vulndb`). Package names are fixture-only
  (`lsca-fixture-*`), so no real advisory can match them.
- Archives are generated at test time by `internal/fixturegen` with fixed
  timestamps and ordering. Malicious archives are never committed as files.
- Golden files hold no wall-clock values: tests zero the database build time
  and the engine versions, which come from the binary's build information.
  `go test ./internal/report ./internal/app -update-golden` rewrites them,
  and CI fails if a test run changes one.
- Offline is asserted: `nettest.Deny` fails a test on any dial, and CI
  repeats the end-to-end scan in a network namespace with no interfaces.
- Real databases and real-toolchain artifacts are used only by the
  non-required differential evaluation (`evaluate.yml`).

## Consequences

- A golden-file change is reviewed as a behaviour change.
- Synthetic fixtures can drift from what real tools produce; the weekly
  evaluation against the real-toolchain corpus exists to catch that.
