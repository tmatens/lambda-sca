# lambda-sca

Offline software composition analysis for AWS Lambda deployment artifacts.

Given a function package, its layers in attach order and the runtime,
`lambda-sca` reports known vulnerabilities in what the function actually
ships, plus three things general-purpose scanners do not:

- **Layer-aware resolution.** When the function and its layers carry
  different versions of a package, which copy the runtime loads, and which
  copies are shadowed. Where AWS documentation does not settle the order, the
  copy is reported as ambiguous, never guessed.
- **Origin attribution.** Every finding says whether it comes from the
  function package or from a specific layer.
- **Blind-spot detection.** Content a scanner cannot see into: bundled or
  minified JavaScript, Python installed without metadata, shaded jars, opaque
  binaries. A scan with blind spots is never reported as clean, and the report
  says how to make the content visible.

It needs no AWS account or credentials. A scan makes no network connections;
only `lambda-sca db update` does.

## Quick start

```sh
lambda-sca db update                       # download the vulnerability database
lambda-sca scan \
  --function function.zip \
  --layer shared-utils=layer1.zip \
  --layer layer2.zip \
  --runtime python3.12
```

Download layers with `aws lambda get-layer-version --arn <arn>` and the
`Content.Location` URL it returns; `lambda-sca` never contacts AWS itself.

Offline, import a database copied from a connected machine:

```sh
lambda-sca db import vulnerability-db.tar.zst
```

## Output

`--output table` (the default) for people, `--output json` for tools (a
versioned schema, ADR-0013), `--output sarif` for code-scanning platforms
(ADR-0014).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Complete scan, no finding at or above `--fail-on` |
| 1 | A loaded or ambiguous finding at or above `--fail-on` (default `high`) |
| 2 | Usage error |
| 3 | Incomplete: blind spots hide content (`--allow-incomplete` to accept) |
| 4 | Input rejected: unsafe or oversized archive, unknown runtime |
| 5 | Vulnerability database missing or older than `--max-db-age` (default 5 days) |
| 10 | Internal error |

Shadowed copies are reported but never fail a scan.

## Bundled functions

When a function is bundled (esbuild, webpack, CDK and SAM defaults), the
packages inside it cannot be read off the artifact. Supply the lockfile the
bundle was built from, and `lambda-sca` matches its packages and marks the
bundle as covered:

```sh
lambda-sca scan --function function.zip --runtime nodejs22.x --lockfile package-lock.json
```

`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`,
`bun.lock` and `deno.lock` are read; development dependencies are left out.
Lockfile packages are reported as `declared` and `ambiguous`: a bundler may
have dropped some of them, so they are not claimed to be loaded, but they do
count towards `--fail-on`.

## Suppressing findings

Record reviewed findings in an OpenVEX document and pass it with `--vex`.
`not_affected` and `fixed` statements stop a finding from failing the scan;
the finding stays in the report with the statement shown (ADR-0015).

## Runtimes

`lambda-sca runtimes` lists every accepted runtime identifier. Layer
resolution is modelled for Python, Node.js and Java; other runtimes are
scanned but every copy of a package is reported. Most Java ordering between a
function and its layers is not documented by AWS, so it is reported as
ambiguous.

## Untrusted input

Archives are treated as hostile: path traversal, links, zip bombs, overlapping
entries and deep nesting are refused or bounded (ADR-0006). Limits are
reported in the output and can be raised by flag.

## Status

Pre-release. The design is in [PLAN.md](PLAN.md); decisions are in
[docs/adr](docs/adr). Releases are signed and can be verified offline:
[docs/verifying-releases.md](docs/verifying-releases.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
