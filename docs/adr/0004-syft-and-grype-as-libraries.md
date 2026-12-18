# 0004. Syft and Grype as libraries

- Status: accepted
- Date: 2026-12-18

## Context

lambda-sca needs Syft to inventory each extracted origin and Grype to match
the inventory against a local vulnerability database. Both are Go projects
that can be imported as libraries or run as binaries. Grype's library API
carries no stability promise before 1.0, and both projects remediate a few
dependency advisories every release (PLAN.md section 4).

Spike A measured the library route (docs/spikes/2026-12-18-spike-a.md):
an 84 MB stripped binary for linux/amd64, 284 modules, offline matching with
updates disabled, a test database built from outside Grype's module, and no
network attempt with the network denied.

## Options

1. **Libraries behind adapters.** One binary to ship and sign. Engine types
   stay inside `internal/catalog` and `internal/match`. Every engine release
   that fixes an advisory means a lambda-sca release.
2. **Binaries, run as subprocesses.** No Go API exposure, but three files to
   ship, verify and keep in version lock; JSON parsing of each engine's output
   format; and the same advisories, only in other files.
3. **Libraries for Syft, binary for Grype.** Mixes the costs of both.

## Decision

Option 1. The spike met none of the fallback conditions in PLAN.md section 9
(binary over about 120 MB; offline operation needing unexported or patched
code; a test database needing copied internals).

Rules for the adapters:

- No Syft or Grype type crosses `internal/catalog` or `internal/match`.
- The catalog adapter selects catalogers explicitly. An extracted Lambda
  artifact is an installed tree, and Syft's default directory selection skips
  `node_modules/*/package.json`.
- The match adapter loads the database with updates disabled and Grype's own
  age check off; `internal/db` checks staleness with an injectable clock.
- Syft is only ever given a directory that `internal/archive` extracted.

## Consequences

- lambda-sca follows Syft and Grype releases (ADR-0005), and they move
  together because Grype pins Syft exactly.
- The binary links code it never calls, including the AWS SDK through
  `hashicorp/go-getter`. ADR-0003's enforcement changes accordingly.
- If Grype's API breaks, only `internal/match` changes. If it breaks badly or
  often, option 2 remains available behind the same interfaces.
