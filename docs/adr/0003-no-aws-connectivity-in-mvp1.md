# 0003. No AWS connectivity in MVP1

- Status: accepted; enforcement superseded by ADR-0020
- Date: 2026-12-18

## Context

Fetching a function's code and layers from AWS would be convenient, but it
brings credentials, IAM permissions, regions and the AWS SDK into a tool whose
point is to analyse files offline. The maintainer decided MVP1 has no AWS
connectivity of any kind.

## Decision

- No AWS SDK, no credentials, no AWS API calls and no mocked AWS APIs in MVP1.
- Input is local files only: a function ZIP, layer ZIPs in attach order and a
  runtime identifier, delivered through the `input.Source` interface.
- A future fetcher implements `input.Source` in a separate Go module and a
  separate binary or build tag, so the default binary cannot reach AWS by
  construction.
- A scan makes no network connections at all. The only command that uses the
  network is `db update`, and only when asked.

## Enforcement

- A test fails if any AWS SDK package is linked into the default binary
  (`go list -deps`).
- A test runs a full scan with the network denied and fails on any dial
  attempt (from M4).

## Consequences

Users download layer ZIPs themselves, for example with
`aws lambda get-layer-version`. The documentation shows how.
