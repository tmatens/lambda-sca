# 0007. Catalog per origin, then resolve

- Status: accepted
- Date: 2026-12-18

## Context

At run time Lambda extracts the function into `/var/task` and merges its
layers, in attach order, into `/opt`. A scanner can either reproduce that
merged tree and catalog it once, or catalog each archive on its own.

## Options

1. Merge the layers into one tree, as Lambda does, and catalog it. A file a
   later layer overwrites disappears, so a shadowed package is never seen,
   and a finding cannot say which archive it came from.
2. Extract and catalog the function and each layer separately, then decide
   which copy the runtime loads from the per-origin inventories and the
   runtime model (ADR-0008).

## Decision

Option 2. `internal/scan` extracts every origin into its own directory
through `internal/archive` and catalogs it on its own; `internal/resolve`
labels every copy loaded, shadowed or ambiguous. Shadowed and ambiguous
copies stay in the report.

## Consequences

- Every finding carries its origin, and a shadowed vulnerable copy is still
  reported: it ships and can be reached by an explicit path.
- Same-path collisions between layers are detected explicitly
  (`mergeCollision`) instead of being decided silently by extraction order.
- Cataloging costs one Syft pass per origin.
