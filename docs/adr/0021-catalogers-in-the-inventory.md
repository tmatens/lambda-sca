# 0021. Catalogers in the inventory

- Status: accepted
- Date: 2026-12-18

## Context

`internal/catalog/syftcat` runs Syft's "directory" cataloger selection over
each extracted origin, adds the `node_modules` cataloger Syft leaves out of
that selection, and removes the OS package-database catalogers, because a
Lambda artifact is an installed tree, not an OS image.

Desktop testing of the public AWS SDK for pandas layer (3.19.0, Python 3.12)
showed eight packages named `cli`, `cli-32`, `cli-64`, `cli-arm64`, `gui`,
`gui-32`, `gui-64` and `gui-arm64`, each version `UNKNOWN`, with no package
URL, labelled `declared` and `loaded`. They are the Windows script launchers
setuptools ships in `setuptools/*.exe`. Syft's `pe-binary-package-cataloger`
reads native (non-.NET) Windows executables and DLLs and, without a version
resource, names the package after the file.

Lambda runs on Amazon Linux. A native Windows executable or DLL in a function
or layer is never loaded. .NET assemblies are also PE files, but Syft's PE
cataloger skips any file with a CLR header and the dotnet catalogers read
those.

## Options

1. Keep the PE cataloger. Every layer that bundles setuptools reports eight
   unmatched, "loaded" packages; the inventory claims a load that cannot
   happen.
2. Drop packages with no version and no package URL, whatever found them.
   Broader than the evidence: other catalogers' versionless packages may
   still be worth listing.
3. Remove the PE cataloger from the selection.

## Decision

Option 3. `pe-binary-package-cataloger` is removed alongside the OS
catalogers. A test with a minimal native PE fixture keeps it out.

## Consequences

- Windows binaries in an artifact are not inventoried. If one ever matters on
  Lambda (it should not: nothing can execute it), it would need a blind-spot
  kind rather than a package.
- Any further cataloger removed from the selection is recorded here.

## Amendment, 2026-12-19: GitHub Actions

Syft's `github-actions-usage-cataloger` and
`github-action-workflow-usage-cataloger` (tag `github-actions`) report the
actions a workflow or action file names. Old releases of the OpenTelemetry
Ruby layer keep each gem's `.gem` archive in `cache/`, and some of those
archives ship `.github/workflows` files, so `step-security/harden-runner`
appeared as a package of a Lambda layer, with nine advisories. Lambda never
runs a workflow. Both catalogers are removed by their tag, and a test keeps
them out.
