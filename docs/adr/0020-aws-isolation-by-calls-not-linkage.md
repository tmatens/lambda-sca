# 0020. AWS isolation by calls and network, not linkage

- Status: accepted
- Date: 2026-12-18
- Supersedes: the "Enforcement" section of ADR-0003

## Context

ADR-0003 excludes AWS connectivity from MVP1 and proposed enforcing it with a
test that fails if any `github.com/aws/` package is linked. Spike A showed that
cannot hold: `syft/internal/file`, used by Syft's own catalogers, imports
`hashicorp/go-getter`, which imports `aws-sdk-go-v2` for its S3 getter, and
Grype's database client does the same (docs/spikes/2026-12-18-spike-a.md).
Running the engines as binaries would execute the same code from another file.

## Options

1. Restate the guarantee in terms of what the tool does.
2. Keep the strict test and maintain forks of Syft and Grype without
   `go-getter`.

## Decision

Option 1, chosen by the maintainer. The guarantee is:

- lambda-sca's own packages import no AWS SDK package;
- no command except `db update` opens a network connection;
- no code path reads AWS credentials or configuration.

Enforcement:

- a test fails if any package under `github.com/tmatens/lambda-sca/` imports a
  package under `github.com/aws/`;
- a full scan runs with the network denied in-process (any dial fails the
  test), and CI repeats it inside a network namespace with no interfaces;
- the AWS fetcher, when it comes, stays a separate module and binary, as
  ADR-0003 says.

## Consequences

The default binary contains AWS SDK code that nothing calls. The release SBOM
lists it, which a reader may question; the README explains why.
