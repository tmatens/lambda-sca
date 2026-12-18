# 0010. Inferred findings

- Status: accepted
- Date: 2026-12-18

## Context

Blind-spot detection recovers some package names and versions from content a
cataloger cannot read: pnpm paths and inlined `package.json` objects in
bundles, `__version__` in stripped Python packages, crate paths in Rust
binaries. The maintainer decided these are matched against the database and
the findings labelled inferred.

Spike A measured how reliable each method is
(docs/spikes/2026-12-18-spike-a.md). License banners named the wrong package
(`lodash.isboolean` ships a "lodash 3.0.3" banner) and produced the only wrong
versions in the run.

## Decision

- A recovered package with a version is matched like a cataloged one. Every
  resulting finding has evidence `inferred` and the recovery method, and the
  report shows them apart from cataloged findings.
- A recovered package without a version is listed with its blind spot and not
  matched: matching every version of a package would flood the report.
- When two methods recover different versions of the same name, no version is
  kept. A missing version is reported; a wrong one is not.
- Methods that may produce a matched finding: `pnpm-path`,
  `inlined-package-json`, `import-name-list+version-file`,
  `import-name+version-file`, `cargo-registry-path`, `banner` (only when it is
  the sole version recovered for that name), and the same methods read from a
  source map.
- Inferred findings count towards severity gating like any other. They can be
  excluded from gating by flag.

## Consequences

- A user sees vulnerabilities in code no other scanner reports on, clearly
  marked as inferred, with the method that found them.
- A wrong inferred version produces a false finding. The conflict rule and the
  method label limit the damage; corpus cases guard each method.
