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

## Install

Download the binary for your platform from the
[latest release](https://github.com/tmatens/lambda-sca/releases/latest),
along with `SHA256SUMS`. Releases ship static binaries for Linux and macOS on
amd64 and arm64:

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify lambda-sca_<version>_linux_amd64 --repo tmatens/lambda-sca
install -m 0755 lambda-sca_<version>_linux_amd64 ~/.local/bin/lambda-sca
```

Every binary carries build provenance and an SBOM, and builds are
reproducible; [verifying-releases.md](docs/verifying-releases.md) covers
offline verification and rebuilding from the tag.

To build from source instead, use the Go version in `go.mod` or newer:

```sh
git clone https://github.com/tmatens/lambda-sca
cd lambda-sca
CGO_ENABLED=0 go build -trimpath -o lambda-sca ./cmd/lambda-sca
```

`CGO_ENABLED=0` gives the same single static binary the releases ship
(ADR-0002); without it Go links against the system C library on Linux.

## Quick start

```sh
lambda-sca db update                       # download the vulnerability database
lambda-sca scan \
  --function function.zip \
  --layer shared-utils=layer1.zip \
  --layer layer2.zip \
  --runtime python3.12
```

Give layers in attach order. `NAME=PATH` sets the name a layer is reported
under; without it, the file name is used.

`lambda-sca` never contacts AWS itself, so download each layer the function
attaches, including third-party layers such as a monitoring vendor's, and
pass them in attach order:

```sh
url=$(aws lambda get-layer-version-by-arn --arn "$LAYER_ARN" \
  --query Content.Location --output text)
curl -fsSL -o vendor-layer.zip "$url"
```

The URL is presigned and expires after ten minutes. Public vendor layers
allow `GetLayerVersion` from any account. `aws lambda get-function
--function-name NAME` lists the attached layer ARNs under
`Configuration.Layers`, and its `Code.Location` downloads the function.

Offline, import a database copied from a connected machine:

```sh
lambda-sca db import vulnerability-db.tar.zst
```

## The vulnerability database

`lambda-sca` matches against Grype's vulnerability database (schema v6), the
same data the open-source `grype` scanner uses. It is a single SQLite file,
about 4 GB on disk in December 2026, kept in the user cache directory
(`~/.cache/lambda-sca/db` on Linux, `~/Library/Caches/lambda-sca/db` on
macOS) unless you pass `--db-dir`.

`scan` never downloads or updates it (ADR-0011):

- With no database, `scan` exits 5 and says where it looked.
- A database built more than `--max-db-age` ago (default 120h, five days)
  also exits 5. The age counts from when the database was **built**, not
  when you downloaded it, and a fresh download is usually already several
  hours old.

`lambda-sca db status` shows the build time and whether it is stale.

### In CI

Standalone `grype` refreshes its database on every run; `lambda-sca` does not,
so a pipeline does it explicitly. Either run `db update` before scanning:

```sh
lambda-sca db update --db-dir "$DB_DIR"
lambda-sca scan --db-dir "$DB_DIR" --function function.zip --runtime python3.12 --output sarif > results.sarif
```

or cache `$DB_DIR` between runs and refresh it at least every few days; `db
update` exits quickly when the cached database is current.

## Example output

### A Python function with vulnerable dependencies

A function package with `requests` 2.31.0, `urllib3` 1.26.18 and `Jinja2`
3.1.2, installed normally (from the evaluation corpus, scanned against the real
vulnerability database):

```console
$ lambda-sca scan --function function.zip --runtime python3.12 --fail-on none
lambda-sca dev  runtime python3.12  database built 2026-12-18

SEVERITY  ID                   PACKAGE   VERSION  FIXED IN  ORIGIN    LOADED  EVIDENCE
High      GHSA-2xpw-w6gg-jr37  urllib3   1.26.18  2.6.0     function  loaded  installed
High      GHSA-38jv-5279-wg99  urllib3   1.26.18  2.6.3     function  loaded  installed
High      GHSA-8988-9cw3-xx77  urllib3   1.26.18  2.8.0     function  loaded  installed
High      GHSA-gm62-xv2j-4w53  urllib3   1.26.18  2.6.0     function  loaded  installed
High      GHSA-qccp-gfcp-xxvc  urllib3   1.26.18  2.7.0     function  loaded  installed
High      GHSA-vxq7-64xx-v4gw  urllib3   1.26.18  2.8.0     function  loaded  installed
Medium    GHSA-34jh-p97f-mpxf  urllib3   1.26.18  1.26.19   function  loaded  installed
Medium    GHSA-9hjg-9r4m-mvj7  requests  2.31.0   2.32.4    function  loaded  installed
Medium    GHSA-9wx4-h78v-vm56  requests  2.31.0   2.32.0    function  loaded  installed
Medium    GHSA-cpwx-vrp4-4pq7  jinja2    3.1.2    3.1.6     function  loaded  installed
...

Scan complete.
```

The table lists findings that can fail the scan first, then those in
shadowed copies or covered by VEX, and ends with a count of each.

Without `--fail-on none` this run exits 1, because loaded High findings are
present.

### A bundled Node.js function

A function using `axios` 1.6.0, `lodash` 4.17.20 and `semver` 7.5.1, bundled
and minified with `esbuild --bundle --minify --platform=node`, as CDK and SAM
do by default. A scanner sees no packages here, and `lambda-sca` says so
instead of reporting a clean result:

```console
$ lambda-sca scan --function function.zip --runtime nodejs22.x --allow-incomplete
lambda-sca dev  runtime nodejs22.x  database built 2026-12-18

No known vulnerabilities in cataloged packages.

Blind spots: content the scan could not see into
KIND        CONFIDENCE  ORIGIN    PATH      RECOVERED                    COVERED BY
bundled-js  high        function  index.js  lodash, mime-db, mime-types  -

To make them visible:
  bundled-js: Bundled code hides which packages it contains. Ship the source
    map, scan the lockfile the bundle was built from, or mark the packages
    external so they are deployed in node_modules.

Scan INCOMPLETE: blind spots hide content from the scan.
```

Without `--allow-incomplete` this run exits 3. Only a few package names
survive minification, without versions, so nothing can be matched; the
lockfile the bundle was built from closes the gap (see
[Bundled functions](#bundled-functions)).

### Layers, shadowing and inferred findings (JSON)

`--output json` lists every package copy with its origin and whether the
runtime loads it, and every finding with its evidence. This excerpt is from the
end-to-end test, whose packages are fixtures (`lsca-fixture-*`): a fixed copy
in a layer is shadowed by a vulnerable copy in the function, and a package
recovered from a minified bundle is matched and labelled `inferred`. Some fields
are omitted.

```json
{
  "complete": false,
  "packages": [
    {
      "index": 1,
      "origin": { "kind": "layer", "name": "deps-layer" },
      "name": "lsca-fixture-py",
      "version": "1.2.0",
      "purl": "pkg:pypi/lsca-fixture-py@1.2.0",
      "locations": ["python/lsca_fixture_py-1.2.0.dist-info/METADATA"],
      "evidence": "installed",
      "resolution": {
        "status": "shadowed",
        "shadowedBy": { "package": 0, "origin": "function", "version": "1.0.0" },
        "cite": "python-package"
      }
    },
    {
      "index": 2,
      "origin": { "kind": "function", "name": "function.zip" },
      "name": "lsca-fixture-npm",
      "version": "1.1.0",
      "locations": ["lib/handler.js"],
      "evidence": "inferred",
      "method": "inlined-package-json",
      "resolution": {
        "status": "ambiguous",
        "reason": "recovered from the bundled-js blind spot at lib/handler.js; load order inside it is not modelled"
      }
    }
  ],
  "findings": [
    {
      "id": "GHSA-fxtr-npm1-0001",
      "severity": "High",
      "fixVersions": ["1.2.0"],
      "package": 2,
      "packageName": "lsca-fixture-npm",
      "version": "1.1.0",
      "origin": { "kind": "function", "name": "function.zip" },
      "resolution": "ambiguous",
      "evidence": "inferred"
    }
  ],
  "blindSpots": [
    {
      "origin": { "kind": "function", "name": "function.zip" },
      "kind": "bundled-js",
      "path": "lib/handler.js",
      "confidence": "high",
      "signals": ["minified"],
      "recovered": [
        { "name": "lsca-fixture-npm", "version": "1.1.0", "ecosystem": "npm", "method": "inlined-package-json" }
      ],
      "remediation": "Bundled code hides which packages it contains. Ship the source map, scan the lockfile the bundle was built from, or mark the packages external so they are deployed in node_modules."
    }
  ]
}
```

### SARIF

`--output sarif` produces one result per finding and per blind spot, located
inside the archive (same fixture scan):

```json
{
  "ruleId": "GHSA-fxtr-pyp1-0001",
  "level": "error",
  "message": {
    "text": "lsca-fixture-py 1.0.0 in function is affected by GHSA-fxtr-pyp1-0001 (loaded, installed). Fixed in 1.2.0."
  },
  "locations": [
    { "physicalLocation": { "artifactLocation": { "uri": "function.zip/lsca_fixture_py-1.0.0.dist-info/METADATA" } } }
  ],
  "properties": { "evidence": "installed", "origin": "function", "resolution": "loaded" }
}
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
| 4 | Input rejected: unsafe or oversized archive, unknown runtime, or an input file (archive, `--vex`, `--lockfile`) that is missing or unreadable |
| 5 | Vulnerability database missing or older than `--max-db-age` (default 5 days) |
| 10 | Internal error |

Shadowed copies are reported but never fail a scan.

## Bundled functions

When a function is bundled (esbuild, webpack, CDK and SAM defaults), the
packages inside it cannot be read off the artifact. Supply the lockfile the
bundle was built from, and `lambda-sca` matches its packages and marks the
bundle as covered:

```console
$ lambda-sca scan --function function.zip --runtime nodejs22.x --lockfile package-lock.json --fail-on none
lambda-sca dev  runtime nodejs22.x  database built 2026-12-18

SEVERITY  ID                   PACKAGE  VERSION  FIXED IN  ORIGIN    LOADED     EVIDENCE
High      GHSA-35jh-r3h4-6jhm  lodash   4.17.20  4.17.21   function  ambiguous  declared
High      GHSA-35jp-ww65-95wh  axios    1.6.0    1.16.0    function  ambiguous  declared
High      GHSA-3g43-6gmg-66jw  axios    1.6.0    1.15.2    function  ambiguous  declared
High      GHSA-43fc-jf86-j433  axios    1.6.0    1.13.5    function  ambiguous  declared
High      GHSA-4hjh-wcwx-xvwj  axios    1.6.0    1.12.0    function  ambiguous  declared
...
37 findings in loaded or ambiguous copies.

Blind spots: content the scan could not see into
KIND        CONFIDENCE  ORIGIN    PATH      RECOVERED                    COVERED BY
bundled-js  high        function  index.js  lodash, mime-db, mime-types  lockfile:package-lock.json

Scan complete.
```

That is the bundled function from the example above, scanned against the real
database with the lockfile it was built from. It finds the same 37
vulnerabilities as a scan of the same function deployed with `node_modules`.
In the evaluation's 24 bundled
artifacts, supplying the lockfile raised the share of present vulnerabilities
found from 8% to 100%, and every scan was complete.

`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`,
`bun.lock` and `deno.lock` are read; development dependencies are left out.
The file name decides how it is parsed, so the file must keep one of those
names (`--lockfile build/package-lock.json` works;
`--lockfile app-lock.json` is refused).
Lockfile packages are reported as `declared` and `ambiguous`: a bundler may
have dropped some of them, so they are not claimed to be loaded, but they do
count towards `--fail-on`.

## Accepting reviewed blind spots

When you have reviewed a blind spot, for example a native library you know
the origin of, accept it by path so it no longer makes the scan incomplete:

```sh
lambda-sca scan --function function.zip --layer deps=layer.zip --runtime python3.12 \
  --accept-blind-spot 'deps:lib/libatomic.so.1'
```

The pattern is `PATH` or `ORIGIN:PATH`, where `ORIGIN` is `function` or a
layer's name (the `NAME=` you gave it, or its file name), and `PATH` is a glob
in which `*` does not cross `/`. Accepted blind spots stay in the report with
`coveredBy: "accepted:<pattern>"` and are suppressed in SARIF. A pattern that
matches nothing prints a warning. `--allow-incomplete` still turns the
blind-spot gate off entirely.

## Suppressing findings

Record reviewed findings in an OpenVEX document and pass it with `--vex`.
`not_affected` and `fixed` statements stop a finding from failing the scan;
the finding stays in the report with the statement shown (ADR-0015).

## Runtimes

`lambda-sca runtimes` lists every accepted runtime identifier. Layer
resolution is modelled for Python, Node.js, Java and Ruby; other runtimes are
scanned but every copy of a package is reported. Most Java ordering between a
function and its layers is not documented by AWS, so it is reported as
ambiguous. For Ruby, a gem installed once in the function's
`vendor/bundle/ruby/X.Y.0` or a layer's `ruby/gems/X.Y.0` is loaded. A gem
with several copies is ambiguous, because RubyGems picks among them by
version rather than by directory. A gem installed for a different Ruby
version is also ambiguous.

## Untrusted input

Archives are treated as hostile: path traversal, links, zip bombs, overlapping
entries and deep nesting are refused or bounded (ADR-0006). Limits are
reported in the output and can be raised by flag.

## Status

0.x. Until 1.0, a minor release may change flags, exit codes or the report
formats; [CHANGELOG.md](CHANGELOG.md) lists every such change. The design is
in [PLAN.md](PLAN.md); decisions are in
[docs/adr](docs/adr). Releases are signed and can be verified offline:
[docs/verifying-releases.md](docs/verifying-releases.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
