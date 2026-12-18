# 0014. SARIF mapping

- Status: accepted
- Date: 2026-12-18

## Context

SARIF 2.1.0 is what code-scanning tools ingest. It is designed for source
files, while lambda-sca reports on files inside deployment archives.

## Decision

- One rule per vulnerability ID, with `security-severity` set from the
  highest CVSS score, or from the severity name when there is none, so GitHub
  code scanning can sort results. One rule per blind-spot kind.
- One result per finding. Its location is `<archive name>/<path inside the
  archive>`, for example `function.zip/requests-2.31.0.dist-info/METADATA`.
  Origin, resolution and evidence go in result properties.
- Level: `error` for Critical and High, `warning` for Medium, `note`
  otherwise. Shadowed copies are always `note`: they are shipped but not
  loaded.
- A VEX `not_affected` or `fixed` statement becomes an external, accepted
  suppression, so the result is kept but marked.
- Blind spots are results too: `warning` at high confidence, `note` when
  possible.
- `partialFingerprints` are hashes of rule, origin, location and package, so
  results stay stable across runs.

## Consequences

Locations point into archives, not into the repository, so code scanning
cannot open them as source. Validation against the published SARIF 2.1.0
schema is not yet automated: the schema host is not reachable from the
development container. That check belongs in CI.
