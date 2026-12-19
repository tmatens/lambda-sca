# Old releases of public Lambda layers

Date: 2026-12-19. Database: Grype v6, built 2026-12-18. Tool: lambda-sca
v0.2.0, plus the GitHub Actions fix in #46.

## Question

The current releases of the eight public layers in `eval/real-layers` have
no findings at all. A function references a layer by version, so it keeps
the version it was deployed with until someone updates it. Does lambda-sca
find anything that matters in versions a function may still pin?

## Method

Each layer project publishes its layers as GitHub release assets. For each
one, the last release on or before 2026-06, 2025-12 and 2024-12 was taken,
where one existed (Datadog's assets were renamed before 2025, and the Ruby
layer is newer than that). That gives 22 layer versions, listed with
their checksums in `layers.json`.

Each was scanned as the only layer of a one-file function on the runtime in
the list, with the default `--fail-on high`. The collector layer is a Go
extension and was scanned with a Python runtime, since the extension root
applies to every modelled family.

```sh
eval/real-layers/fetch.sh DIR eval/old-layers/layers.json
lambda-sca scan --function fn.zip --layer DIR/<file> --runtime <runtime> --output json
```

Counts are distinct advisories. "In loaded copies" counts the Critical and
High advisories that hit a copy resolved as `loaded`. The rest hit
`ambiguous` copies, which also fail the scan.

## Results

| Layer | Version | Released | Exit | Critical | High | In loaded copies | Most affected |
|---|---|---|---|---|---|---|---|
| AWS SDK for pandas | 3.17.0 | 2026-06-25 | 1 (incomplete) | 1 | 14 | 15 | aiohttp, soupsieve, certifi |
| AWS SDK for pandas | 3.14.0 | 2025-10-30 | 1 | 2 | 21 | 21 | aiohttp, soupsieve, certifi |
| AWS SDK for pandas | 3.10.1 | 2024-12-04 | 1 | 2 | 25 | 25 | aiohttp, soupsieve, redshift-connector |
| Datadog Python | 8.125.0 | 2026-05-06 | 1 | 0 | 3 | 3 | ddtrace |
| Datadog Python | 8.120.0 | 2025-12-11 | 1 (incomplete) | 0 | 7 | 7 | ddtrace, ujson, protobuf |
| Sentry Python | 2.64.0 | 2026-06-30 | 1 | 1 | 2 | 3 | urllib3, certifi |
| Sentry Python | 2.48.0 | 2025-12-16 | 1 | 1 | 5 | 6 | urllib3, certifi |
| Sentry Python | 2.19.2 | 2024-12-06 | 1 | 1 | 6 | 7 | urllib3, certifi |
| OpenTelemetry Python | 0.20.0 | 2026-05-08 | 1 | 1 | 0 | 1 | certifi |
| OpenTelemetry Python | 0.17.0 | 2025-10-22 | 1 | 1 | 1 | 2 | certifi, protobuf |
| OpenTelemetry Python | 0.11.0 | 2024-11-12 | 1 | 1 | 2 | 3 | protobuf, certifi |
| OpenTelemetry Node.js | 0.22.0 | 2026-05-08 | 3 (incomplete) | 0 | 0 | 0 | - |
| OpenTelemetry Node.js | 0.19.0 | 2025-12-09 | 3 (incomplete) | 0 | 0 | 0 | - |
| OpenTelemetry Node.js | 0.11.0 | 2024-11-12 | 1 (incomplete) | 1 | 6 | 7 | protobufjs, @opentelemetry/propagator-jaeger |
| OpenTelemetry Java wrapper | 0.20.0 | 2026-05-08 | 1 | 0 | 8 | 8 | jackson-databind, jackson-core |
| OpenTelemetry Java wrapper | 0.17.0 | 2025-11-27 | 1 | 0 | 8 | 8 | jackson-databind, jackson-core |
| OpenTelemetry Java wrapper | 0.10.0 | 2024-11-12 | 1 | 0 | 8 | 8 | jackson-databind, jackson-core |
| OpenTelemetry Ruby | 0.14.0 | 2026-05-08 | 1 | 0 | 4 | 3 | erb, net-imap, addressable |
| OpenTelemetry Ruby | 0.11.0 | 2025-11-27 | 1 | 0 | 8 | 3 | erb, net-imap, activesupport |
| OpenTelemetry collector | 0.22.0 | 2026-05-08 | 1 | 9 | 46 | 55 | stdlib, golang.org/x/crypto, golang.org/x/net |
| OpenTelemetry collector | 0.19.0 | 2025-11-27 | 1 | 11 | 58 | 69 | stdlib, golang.org/x/crypto, golang.org/x/net |
| OpenTelemetry collector | 0.12.0 | 2024-11-12 | 1 | 13 | 60 | 73 | stdlib, golang.org/x/crypto, golang.org/x/net |

- **20 of 22 versions fail the scan on Critical or High
  advisories.** 7 of the 8 versions released in May or June
  2026, about six months old, already do. The other two are the OpenTelemetry
  Node.js layers since 0.19.0: they ship bundled JavaScript, and lambda-sca
  reports them incomplete (exit 3) rather than clean.
- Almost every advisory is in a copy lambda-sca resolves as `loaded`. The
  exception is the Ruby layer, where the 3.4 and 4.0 gem trees are off the
  `ruby3.3` search path and resolve as `ambiguous`.
- The same projects' current releases have no findings, so upgrading the
  layer clears all of these.
- Most of the advisories are in third-party dependencies the layer bundles:
  `certifi`, `urllib3`, `aiohttp`, `protobuf`, Jackson, and the Go standard
  library and `golang.org/x` modules the collector is built with. A few are
  in the vendors' own packages (`ddtrace`, `@opentelemetry/propagator-jaeger`).

Advisories published after a layer's release could not have been known
when it shipped. The point is exposure: a function that still pins that
version carries them today.

## Compared with plain Grype

Plain Grype v0.124.0 on the unpacked layer, with the same database, found
the same distinct advisories for every Python, Java and Ruby layer. Its
match counts are higher where a package also appears in a lockfile inside
another package, which lambda-sca deduplicates. Two differences:

- **OpenTelemetry Node.js 0.11.0:** lambda-sca reports 7 Critical and High
  advisories, and Grype none. Grype's directory scan does not read
  `node_modules/*/package.json`.
- **OpenTelemetry collector:** lambda-sca reports 21 to 28 more distinct
  Critical and High advisories per version, in `golang.org/x/crypto`,
  `golang.org/x/net` and the standard library. Grype finds them all when it
  is given Syft v1.58.0's SBOM of the same files, but not from its own
  directory scan. The cause is not yet isolated. The database lists the
  advisories as affecting the versions in the binary (for example,
  GHSA-5cgq-3rg8-m6cv, Critical, `golang.org/x/crypto` below 0.52.0; the
  binary has v0.50.0).

## Defect found

Old OpenTelemetry Ruby releases cache gem archives that ship
`.github/workflows` files, and lambda-sca reported the GitHub Actions they
name as layer packages, with nine Medium advisories. That is fixed in #46,
and the results above are with the fix.
