# 0013. Findings model and JSON schema versioning

- Status: accepted
- Date: 2026-12-18

## Context

The JSON report is what CI pipelines and other tools consume, so it needs a
contract. The model also has to carry what makes lambda-sca different: the
origin of every package, whether the runtime loads it, and how it was found.

## Decision

- The report (`internal/report`) lists every package copy once, with its
  origin, locations, evidence (`installed`, `declared`, `inferred` plus the
  method) and resolution (`loaded`, `shadowed` with the winning copy,
  `ambiguous` with the candidates, `not-modelled`). Findings refer to package
  copies by index and repeat the fields a reader filters on. Blind spots are a
  separate list. The header carries tool, engine and database versions, the
  limits in force, and `complete`.
- `schemaVersion` is `MAJOR.MINOR`. Adding a field bumps the minor; removing,
  renaming or changing the meaning of a field bumps the major. Consumers should
  reject an unknown major.
- Output is deterministic: sorted, and with no wall-clock values except the
  database build time.

## Consequences

The table and SARIF outputs are derived from this model and are not
contracts. Golden files guard all three.
