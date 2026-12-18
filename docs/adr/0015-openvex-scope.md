# 0015. OpenVEX scope

- Status: accepted
- Date: 2026-12-18

## Context

Users need to record that a finding does not apply, with a reason, in a
standard form. OpenVEX is that form. Its products are usually PURLs.

## Decision

- Statements are package-level: a product is a PURL, matched without
  qualifiers or subpath; a product without a version matches every version.
  Origin-scoped statements (this layer, not that one) are out of scope for
  MVP1.
- A statement's vulnerability name and aliases are matched against a
  finding's ID and aliases in both directions, so a statement about a CVE
  applies to the GHSA finding that aliases it. When neither side carries the
  other's ID (the alias gap), nothing connects them, and the finding stands.
- `not_affected` (which must carry a justification) and `fixed` stop a finding
  from gating; `affected` and `under_investigation` annotate it. The finding
  always stays in the report with the statement shown.
- With several documents, the statement with the latest timestamp wins.
- Both the current object form and the earlier string form of `vulnerability`
  and `products` are read.

## Consequences

Suppression is explicit, reviewable and portable to other tools that read
OpenVEX. The alias gap is tested so its behaviour does not change silently.
