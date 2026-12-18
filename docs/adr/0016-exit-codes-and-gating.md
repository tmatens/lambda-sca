# 0016. Exit codes and CI gating

- Status: accepted
- Date: 2026-12-18

## Context

lambda-sca runs in CI, where the exit code is the decision. The maintainer
decided that blind spots fail a scan by default (ADR-0009) and that a baseline
comparison gate waits until after MVP1.

## Decision

| Code | Meaning |
|---|---|
| 0 | Complete scan, no gating finding |
| 1 | A finding at or above `--fail-on` (default `high`) in a copy that is loaded or ambiguous, without a VEX `not_affected` or `fixed` statement |
| 2 | Usage error |
| 3 | Incomplete: a blind spot at the gating confidence (`--allow-incomplete` turns this off; `--strict-blind-spots` adds "possible" ones) |
| 4 | Input rejected: unsafe or oversized archive, unknown runtime, or a missing, unreadable or malformed input file (function, layer, `--vex`, `--lockfile`) |
| 5 | Vulnerability database missing or stale |
| 10 | Internal error |

When several apply, the lowest non-zero code wins, so a scan with both
vulnerabilities and blind spots exits 1. The report's `complete` field still
says the scan was incomplete.

Shadowed copies never gate: the runtime does not load them, though the report
lists them. Ambiguous copies do gate, because the tool cannot show they are not
loaded. Inferred findings gate like any other (ADR-0010).

## Consequences

- `--fail-on high` is a default chosen by the implementer, not by the
  maintainer; `--fail-on none` turns vulnerability gating off.
- A baseline gate, when added, will sit between 1 and 3 in precedence.
