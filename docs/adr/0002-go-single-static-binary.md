# 0002. Go, single static binary

- Status: accepted
- Date: 2026-12-18

## Context

The tool runs in CI pipelines and on developer machines, often where nothing
can be installed beyond a downloaded file. Its two engines, Syft and Grype, are
Go projects.

## Options

1. Go, one statically linked binary per platform (`CGO_ENABLED=0`).
2. Python or Node.js wrapping the Syft and Grype binaries. Users would install
   an interpreter and three tools.
3. Go, wrapping the Syft and Grype binaries. One language, but three files to
   install and version together.

## Decision

Option 1. Whether Syft and Grype are linked as libraries or run as binaries is
a separate decision (ADR-0004), made after spike A measures binary size and API
exposure.

## Consequences

- Release builds cover linux and macOS on amd64 and arm64; Windows comes later,
  after the archive code's path handling is reviewed for it.
- Any dependency that needs cgo is ruled out. Grype's database driver is pure
  Go [verified in the plan's research].
- If Syft and Grype are linked, the binary inherits their dependency
  advisories, which sets the release cadence (ADR-0005).
