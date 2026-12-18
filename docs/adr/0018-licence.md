# 0018. Licence

- Status: accepted
- Date: 2026-12-18

## Context

The project is intended to be open source. It links Syft and Grype, both
Apache-2.0, and their transitive dependencies.

## Options

1. Apache-2.0: explicit patent grant, same as the engines.
2. MIT: shorter, no patent grant.

## Decision

Apache-2.0, chosen by the maintainer, subject to employer open-source clearance
before the repository is public or anything is released.

## Consequences

- `LICENSE` holds the unmodified Apache-2.0 text.
- Contributions are under the same licence, certified by DCO sign-off.
- Compatibility of every linked module's licence is checked once the engines
  are added (spike A), and the release SBOM records them.
