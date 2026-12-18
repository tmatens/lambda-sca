# 0017. Release signing, provenance and SBOM

- Status: accepted
- Date: 2026-12-18

## Context

The maintainer required signed releases with provenance and an SBOM, and a
human gate before anything is published. Users of a security tool should be
able to verify a binary without trusting the download path, including
offline.

## Options

1. GitHub artifact attestations (Sigstore keyless, SLSA provenance), verified
   with `gh attestation verify`.
2. cosign signatures and a separate provenance generator.
3. A long-lived signing key.

## Decision

Option 1. The release workflow builds each binary twice and fails on any
difference, writes checksums, generates an SPDX SBOM with Syft, and records
build provenance and the SBOM as attestations bound to the checksums.
Publishing creates a draft GitHub release, and only after a person approves
the protected `release` environment. The maintainer pushes the signed tag.

docs/verifying-releases.md gives the online, offline and rebuild procedures.

## Consequences

- No signing key to store or rotate.
- Offline verification needs the attestation bundle and Sigstore trusted root
  fetched once in advance.
- The release environment and its required reviewer must be configured in the
  repository settings; the workflow cannot create them.
