# lambda-sca: project plan

Status: draft for review. This document is a plan only; no implementation exists yet.

`lambda-sca` is a Go command-line tool that scans AWS Lambda deployment
artifacts (one function ZIP, zero or more layer ZIPs, a runtime identifier) for
known vulnerabilities, without network access at scan time.

## How to read this plan

Every external claim carries one of four marks:

- **[V]** verified by reading source or release data at the stated version, or
  by running it.
- **[R]** taken from the research note
  [`docs/research/2026-12-17-lambda-layers-and-anchore-docs.md`](docs/research/2026-12-17-lambda-layers-and-anchore-docs.md).
  That note read stored copies of the pages (dated 2026-11-05 to 2026-12-17),
  some in full and some as summaries. Better than a snippet, still not a live
  read; check the URL in the note before quoting a sentence in an ADR.
- **[S]** taken from a search-result snippet of the page, not the page itself.
  Treat as probably right, not as confirmed.
- **[U]** could not be verified. Listed again in [Risks and unknowns](#12-risks-and-unknowns).

Versions used for verification, all read on 2026-12-18: Syft v1.58.0, Grype
v0.124.0, grype-db v0.55.0, esbuild 0.28.2, Go 1.26.10.

Decisions that belong to the maintainer are marked **Decision (yours)** and
carry options and a recommendation.

---

## 1. Scope and non-goals

### What the tool is

Running `syft` and then `grype` over a ZIP already produces a vulnerability
list. `lambda-sca` is worth building only for three things that pipeline does
not do:

1. **Layer-aware resolution.** When the function and several layers ship the
   same package, report which copy the runtime would load, and which copies are
   shadowed.
2. **Origin attribution.** Every finding names where it came from: the function
   package, or a specific layer by position and name.
3. **Blind-spot detection.** When part of an artifact cannot be cataloged
   (bundled or minified JavaScript, Python with stripped metadata, shaded Java
   jars, opaque binaries), the report says so. A scan with blind spots is never
   presented as clean, and by decision it fails by default.

Everything else (archive handling, SBOM generation, matching, output formats,
database management, releases) is plumbing in service of those three.

### In scope for MVP1

- Input: local ZIP files and a runtime identifier. Runtimes: Python, Node.js
  and Java. Other runtimes are accepted, scanned without resolution, and
  reported as "precedence not modelled".
- SBOM through Syft and matching through Grype, both version-pinned.
- Output as a table, JSON and SARIF. OpenVEX documents accepted as input for
  suppressions.
- Hard limits on untrusted archives from the first commit that touches one.
- Signed releases with provenance and an SBOM. Decisions recorded as ADRs.

### Non-goals for MVP1, and where each would attach later

| Not in MVP1 | Where it would attach |
|---|---|
| Fetching from AWS, account or fleet enumeration | A second implementation of the `input.Source` interface ([section 2](#2-architecture)), in its own Go module so the core binary never links it |
| IAM or exposure context | An enrichment stage between matching and reporting that annotates findings; the findings model reserves an open `context` field |
| Graph features | A consumer of the versioned JSON output; nothing in the core |
| Container-image functions | Another `input.Source`, cataloged through Syft's image source; layer resolution does not apply |
| Other clouds | A new runtime model and a new `input.Source`; resolution and blind-spot packages are already cloud-neutral |

MVP1 contains no AWS SDK calls, no credentials handling and no mocked AWS APIs.

### Things in the brief that are ambiguous or look wrong

1. **"Fully offline" and a database update command pull in opposite
   directions.** This plan reads it as: *scanning* never opens a network
   connection, under any flag. `lambda-sca db update` is the single command
   that does, and `lambda-sca db import <file>` exists for air-gapped use.
   Grype's default is to auto-update on scan [V]; we turn that off.
2. **"No AWS connectivity of any kind" is true of behaviour, not of the
   binary's contents.** Syft and Grype depend on `hashicorp/go-getter`, which
   pulls in the AWS SDK's S3 and STS clients [V]. If we import them as
   libraries, that code is linked into our binary even though we never call
   it. The spike measures whether it can be excluded; if it cannot, the README
   has to say so plainly.
3. **The precedence belief in the brief is only partly confirmed.** "Layers
   extract to `/opt` in order" and "function code takes precedence" hold for
   Python and Node.js [R]. For Java, no AWS page orders function classes
   against layer jars [R]. And no page states which layer wins when two layers
   carry the same path; "later wins" is implied by the phrase "merge order"
   only [R]. See [section 5](#5-layer-and-precedence-rules).
4. **Packages the runtime itself provides are invisible to this tool.** The
   Node.js, Python and Ruby runtimes include an AWS SDK [R]. They are
   in no ZIP the user supplies. The report carries a standing note that
   runtime-provided libraries are not scanned.
5. **"SBOM via Syft" does not get us blind-spot detection for free.** Syft has
   an "unknowns" feature, but it does not cover bundled JavaScript, stripped
   Python or shaded jars [V]. The detectors are ours to build
   ([section 6](#6-blind-spot-detection)).
6. **Syft must never be handed an untrusted archive directly.** Its top-level
   archive extraction checks path traversal but has no size or entry-count
   bound, and its default Java jar-in-jar recursion is described as unbounded
   in its own option help [V]. Our own ingestion runs first, always.

---

## 2. Architecture

### Data flow

```
 function.zip, layer ZIPs (ordered), runtime id
                    |
              input.Source            <-- seam: a future AWS fetcher implements this
                    |
          archive  (limits, safe extraction, per-file origin manifest)
                    |
        +-----------+------------+
        |                        |
   catalog (Syft)          blindspot (our detectors)
   one pass per origin     one pass per origin
        |                        |
        +-----------+------------+
                    |
          resolve  (runtime model: loaded / shadowed / ambiguous)
                    |
           match (Grype, local DB only)  <-- vex (OpenVEX)
                    |
          [enrichment seam, empty in MVP1]
                    |
        report  (table | JSON | SARIF) + exit code
```

Two design choices carry the differentiators:

- **Catalog each origin separately, then resolve.** The function and each
  layer are extracted to their own directory and cataloged on their own. A
  merged `/opt` tree would lose shadowed packages and blur attribution. The
  resolver then computes, from the per-origin inventories and the runtime
  model, which copy is loaded.
- **Shadowed and ambiguous copies stay in the report.** They are labelled, not
  dropped. A shadowed vulnerable copy is still shipped and can still be
  reached by an explicit path.

### Packages

| Package | Responsibility |
|---|---|
| `cmd/lambda-sca` | Entry point only |
| `internal/cli` | Commands (`scan`, `db update`, `db import`, `db status`, `version`), flags, exit codes |
| `internal/input` | `Source` interface and `LocalSource`. A source yields the function archive, the ordered layer archives with display names, and the runtime id |
| `internal/archive` | Limits, safe extraction into a temp directory, origin manifest. No knowledge of Lambda |
| `internal/runtime` | Runtime id table and per-runtime search-path model, as data with a citation per rule |
| `internal/catalog` | Adapter over Syft. Returns packages with file locations mapped back to origins |
| `internal/blindspot` | Detectors and partial recovery for bundles, stripped Python, shaded jars, opaque binaries, skipped content |
| `internal/resolve` | Applies the runtime model to the per-origin inventories |
| `internal/match` | Adapter over Grype; database loading with updates disabled |
| `internal/db` | Database update, import and status |
| `internal/vex` | OpenVEX loading and application |
| `internal/report` | The findings model and the three presenters |
| `internal/fixturegen` | Deterministic test-fixture builder (test-only) |

Syft and Grype types do not cross the `catalog` and `match` boundaries. That
keeps the library-versus-binary decision ([section 4](#4-syft-and-grype-library-or-binary))
reversible and confines a breaking Grype API change to one package.

### The AWS seam

```
type Source interface {
    Artifacts(ctx) (ArtifactSet, error)   // function, ordered layers, runtime
}
```

`LocalSource` is the only implementation in MVP1. A fetcher would live in a
separate Go module (for example `lambda-sca/awsfetch`) and a separate binary or
build tag, so the default binary's "no AWS" property is structural.

### Findings model (sketch)

Each finding carries: vulnerability id and aliases, package name and version,
package type, **origin** (function, or layer index and name), **resolution**
(`loaded`, `shadowed-by <origin>`, `ambiguous`, `not-modelled`), **evidence**
(`cataloged`, `declared-only`, `inferred` with the method), fix versions,
severity, VEX status, and file locations. Blind spots are a second list with
kind, origin, path, what was recovered, and a remediation hint. The report
header carries database build date and schema, tool and engine versions, the
limits in force, and an overall `complete: true|false`.

---

## 3. Prior art

Read from source on 2026-12-18 unless marked.

| Project | What it is | Layers | CVE matching | Licence |
|---|---|---|---|---|
| `src.agwa.name/deepscan` (github.com/AGWA/deepscan, v0.8.0) | Go library that walks nested archives and hands each file to a callback; ships a `govulncheck` wrapper for Go binaries [V] | None. Its `lambda://` scheme fetches every function in an account; layers are not fetched or merged [V] | Go binaries only [V] | MIT text plus the X11 no-advertising clause; no SPDX id in the repo, closest match `X11` [V, SPDX id is my reading] |
| `srcclr/analyze-aws-lambda` | Two short Bash scripts around the AWS CLI and a proprietary scanner; dormant since 2021 [V] | Scans layers as an unrelated set; no mapping to functions, no precedence [V] | Delegated to a proprietary cloud service [V] | None. No LICENSE file [V] |
| `sarahtauseef129/LambdaTrace` | Python prototype: fetches with boto3, queries OSV online, builds a graph and a risk ranking [V] | Tags each package as function or layer; no merge order, no shadowing [V] | Yes, through the OSV API; Python only, by `dist-info` directory name [V] | None. No LICENSE file [V] |
| `Apilify/lasa` (PyPI `lasa` 0.9.0) | Python tool that scores a Lambda ZIP and can fail a pull request when the score drops below a baseline [V] | Yes, but only when it fetches from AWS; no local layer input. Function wins over layers; between layers the *earlier* one wins on a path collision; merge is per file path; findings are not attributed to a layer [V] | Partly. It looks packages up in OSV and keeps only CVEs on CISA's Known Exploited Vulnerabilities list, by design [V] | MIT [V] |

`lasa` is the closest tool to the MVP1 shape, so plainly: **it already does CVE
matching and layer handling, in a narrow form.** It is not offline in our sense
(live calls to OSV, PyPI and npm, with a cache) [V]. It has no blind-spot
detection: packages come from `dist-info`, requirements files and
`node_modules/*/package.json`, so a bundled or stripped artifact scores as
having *fewer* dependencies [V]. It reads whole archives into memory with no
limits [V].

### Reuse, avoid, differ

| Project | Reuse | Avoid | How lambda-sca differs |
|---|---|---|---|
| deepscan | Ideas: the callback-per-file walker with a provenance path; cheap pre-checks before expensive analysis; build tags to keep optional features out of the binary. Licence permits code reuse with attribution | Taking it as a dependency for ingestion: it has no depth, size, ratio or entry limits, reads non-file zips fully into memory, and dispatches on file suffix only (misses `.jar`, `.whl`) [V]. Its AWS fetcher | We need hard limits and per-origin extraction; it is a generic walker with no Lambda model |
| analyze-aws-lambda | Nothing but the observation that dependencies live in layers | All of it; no licence means ideas only | It scans layers and functions as unrelated sets through a proprietary service |
| LambdaTrace | Ideas only: the vulnerability → package → layer → functions chain, and "shared layer" as a reporting dimension (a later, fleet-level feature) | Online lookups, `dist-info`-only detection, in-memory zips. No licence means ideas only | Offline, three runtimes, precedence, blind spots |
| lasa | Ideas, and code if useful (MIT): the baseline "ratchet" gate for CI; layer path normalisation as a cross-check for ours | Scoring in place of findings; per-path merge; earlier-layer-wins | Full advisory matching, offline database, local layer input, package-level resolution, attribution, blind spots |

Other tools, noted briefly:

- **Amazon Inspector** scans function dependencies and attached layers, and
  documents that it does not scan the runtime-provided SDK [S]. Nothing found
  on precedence or shadowing [S]. It is a managed service, not an offline tool.
- **Trivy's AWS plugin** and **Prowler** cover Lambda configuration, not
  package vulnerabilities in ZIPs [V for the repository READMEs and check lists].
- Commercial scanners (Prisma Cloud, Qualys, Tenable, Snyk) advertise Lambda
  and layer scanning [S]; none was examined.

No prior art was found that models layer precedence at package level.

---

## 4. Syft and Grype: library or binary

### Findings

- **Anchore guidance.** Nothing recommends one integration style over the
  other, in the repositories [V] or on the documentation site [R]. Syft
  describes itself as "a CLI tool and Go library", ships a library `examples/`
  directory [V], and its architecture page describes CLI and library as
  separate layers [R]. Syft's v1.0 announcement says version 1 "signals a
  stabilization of the CLI and API" and ties breaking changes to a major
  version; it does not say "Go API" [R].
- **Grype API stability.** Grype is v0.x with no stated promise anywhere [R]. Its
  top-level entry points (`LoadVulnerabilityDB`, `VulnerabilityMatcher`) kept
  identical signatures between v0.104.2 (2025-12) and v0.124.0; fields were
  only added [V]. Sub-packages were not diffed [U].
- **Size.** Released linux/amd64 binaries unpack to about 93 MB (Syft) and 96 MB
  (Grype). Their `go.mod` files require about 335 and 352 modules [V]. Grype
  embeds Syft, so a binary importing both is closer to one Grype than to the sum.
- **Static build.** Both build with `CGO_ENABLED=0`; SQLite is pure Go [V].
- **Inherited vulnerabilities.** Both projects publish a "vulnerabilities
  remediated" line per release. Over the last twelve months that totals 37
  across 11 Grype releases and 32 across 11 Syft releases, one to eight per
  release, on a cadence of two to three weeks [V]. Security fixes go only to
  the latest release [V]. The count currently open could not be measured [U].
- **Cadence.** Grype v0.124.0 requires Syft v1.58.0 exactly; they move together [V].

### Recommendation

Import both as Go libraries, pinned in `go.mod`, behind the two adapter
packages.

- Shelling out contradicts the "single static binary" decision unless the
  binaries are embedded and unpacked at run time, which is larger (two engines
  plus ours), slower, and needs a writable executable directory.
- Library use gives us Syft's per-package file locations and Grype's match
  details as data, which attribution needs.
- The cost is real and recurring: we inherit their dependency advisories and
  must release at roughly their cadence. That is an operating commitment, not
  a one-time cost, and it is recorded as an ADR.

The spike ([section 9](#9-first-spike)) tests this recommendation and can
overturn it.

### Grype database handling

- `lambda-sca db update` downloads the current database; `db import <file>`
  installs a local archive and verifies a supplied checksum; `db status` prints
  build date, schema and age. Grype's library exposes all three paths [V].
- `scan` loads the database with updates disabled and never checks for an
  application update. With no database installed it fails with instructions.
- Staleness is reported, not hidden: the database build date is in every
  report, and `--max-db-age` turns an old database into a failure. Grype's own
  default treats a database older than five days as invalid [V]; a stricter or
  looser default is an ADR.
- We do not redistribute the database. No single licence statement for the
  compiled database was found [U].
- Database schema is v6 [V]. A "v7 wish list" issue is open upstream [V], so a
  schema change during this project is plausible.
- Size was about 65 MB compressed and 900 MB unpacked in March 2025 [R]; the
  current size is not stated anywhere read [U].
- **Deterministic tests** do not use the real database. Grype exposes
  `grype/db/v6/testdb.BuildFromFlatFileDir`, which builds a v6 database from a
  directory of advisory records with a fixed build time [V]. Our tests build a
  tiny database from checked-in records that reference fixture-only package
  names, so results cannot drift when real advisories change.
- A separate scheduled CI job runs a small corpus against a real database
  pinned by URL and SHA-256, the way Grype's own quality gate does [V]. How
  long old archives stay downloadable is not documented [U], so that job is
  advisory, never a required check.

### OpenVEX and SARIF

- Grype accepts OpenVEX through its `vex` package. `not_affected` and `fixed`
  suppress matches; `affected` and `under_investigation` are opt-in [V].
- For non-image sources Grype matches a statement's product against the
  matched package's own purl [V]. That works for us without inventing a
  product identifier, but it cannot express "not affected in layer 2 only".
  Whether to support origin-scoped statements is an ADR.
- Known upstream gap: a CVE-keyed statement does not suppress a match keyed by
  a GHSA or Go advisory id (open issue, 2026-12) [V]. We need a test for this
  and possibly our own alias handling.
- VEX behaviour was read from code, not run end to end [U].
- Grype has a SARIF presenter [V], but it knows nothing of origin, resolution
  or blind spots. All three presenters are ours, over one findings model.

---

## 5. Layer and precedence rules

Everything below is [R] unless marked: it comes from the research note, which
read stored copies of the AWS pages, and it agrees with independent search
snippets. The note has the URL and copy date per page. What the documentation
leaves open is settled by a one-off manual experiment (spike B) that runs
before M5 without blocking earlier milestones; any case it has not settled
reports as `ambiguous`.

### What the documentation says

- Lambda extracts layer contents into `/opt`. "The order in which you add the
  layers is the order in which Lambda merges the layer content."
- Function code is mounted at `/var/task`.
- Up to five layers; function plus layers at most 250 MB unzipped.
- Layer paths: `python/` and `python/lib/python3.x/site-packages`;
  `nodejs/node_modules` and `nodejs/nodeXX/node_modules`; `java/lib`; `bin`
  on `PATH` and `lib` on `LD_LIBRARY_PATH` for every runtime.
- **Python:** `/var/task` is searched first; layer directories take precedence
  over runtime-included libraries; "dependencies in your deployment package
  also have precedence over dependencies in layers".
- **Node.js:** the same sentence about deployment package over layers. The
  documented `NODE_PATH` sample lists the versioned layer directory before the
  unversioned one, but it still says `node12`, so it is stale. The search is
  described as applying to both `import` and `require`; whether and from which
  version ES modules honour `NODE_PATH` is not stated on the English pages.
- **Java:** "Lambda loads JAR files in Unicode alphabetical order. If multiple
  JAR files in the lib directory contain the same class, the first one is
  used." This is about the function's own `lib` directory. The same page
  gives a one-liner for finding duplicate classes across `lib/*.jar`, which is
  the check our resolver needs.
- **Runtime identifiers:** the note lists the current and deprecated tables.
  Current Python runs 3.11 to 3.15, Node.js 22 to 26, Java 8 to 25 (with
  `.al2023` variants). Functions on deprecated runtimes keep running, so the
  tool accepts deprecated identifiers and flags them. The published layer-path
  table has no row for Node.js 24 or 26 although both are supported, so it is
  incomplete.

### What the documentation does not state

1. Which layer wins on a same-path collision.
2. For Python, whether `/opt/python` or `/opt/python/lib/python3.x/site-packages`
   comes first.
3. For Java, any ordering between function classes, the function's `lib/*.jar`
   and `/opt/java/lib/*.jar`, or between jars from different layers.
4. For Node.js, the current `NODE_PATH` value (the documented example is from
   the Node 12 era) and where the bundled SDK resolves from.
5. Handling of symlinks, case collisions, and file-versus-directory collisions
   between layers.

### Consequences for the design

- The runtime model is **data, with a citation and a confidence per rule**.
  A rule that is not established does not get guessed: the resolver returns
  `ambiguous` and the report shows every candidate copy.
- Layer merging is per file, package resolution is per package, and they can
  disagree. Two layers that both install `requests` under the same directory
  leave two `dist-info` directories and one set of module files, a mix of
  both versions. The resolver detects an import root contributed by more than
  one layer and reports it as a **merge collision**, attributing files by
  origin.
- Node.js resolution is not a single winner per name: nested `node_modules`
  directories legitimately load several versions. Shadowing applies only
  between search roots (function root, then each `NODE_PATH` entry).
- **Decided: the precedence experiment runs before M5 and blocks nothing
  before it.** It is done once, by hand, in any AWS account: the five tests in
  the research note, one throwaway function per runtime, about half a day. The
  tool itself stays offline; the experiment only produces cited rules and
  fixtures.
- **Fallback if it has not run by M5:** M5 ships the documented rules only.
  Function-over-layer is resolved for Python and Node.js; a package present in
  two layers is `ambiguous`; the two Python layer directories are `ambiguous`
  against each other; Java resolves only duplicates among jars in the
  function's own `lib` directory. Java resolution is then mostly `ambiguous`,
  and the documentation must say so.

---

## 6. Blind-spot detection

### What Syft's "unknowns" gives us

Syft can attach reasons to files it could not turn into packages: cataloger
errors, executables with no package, and archives not expanded. It appears only
in Syft's own JSON format [V].

| Category | Covered by Syft unknowns? |
|---|---|
| Bundled JavaScript | No. A `.js` file is neither an executable nor an archive [V] |
| Stripped Python | Only incidentally: orphaned `.so` files are flagged, with no package name [V] |
| Shaded jar | No. The jar yields a main package, so its unknowns are removed [V] |
| Opaque binaries | Yes; this is the designed case [V] |

Syft's behaviour here was read from source, not observed running [U]. One
caveat from that reading: the unexpanded-archive check only sees files Syft
holds metadata for, and under the default file selection that excludes
archives no package owns, so it may be largely inert unless file selection is
set to `all` [V from source]. The research note is more optimistic on this
point; the spike settles it. We use unknowns for binaries, verify it for
archives, and build the other three detectors ourselves.

### Bundled JavaScript: how far can it go

Measured on one esbuild bundle of 28 packages; indicative, not a benchmark [V]:

| Bundle state | Names recovered | Name and version |
|---|---|---|
| Not minified, npm layout (the CDK default [V]) | about 100%, from `// node_modules/<pkg>/…` comments | about 5–10% |
| Not minified, pnpm layout | about 100% | about 100% (the path carries `pkg@version`) |
| Source map or metafile shipped | about 100% | versions only with pnpm paths |
| Minified, no source map (the SAM default [V]) | about 10–15%, from surviving licence comments | under 10% |

Other facts that shape the design:

- Neither Syft nor Trivy has a bundle, source-map or metafile cataloger [V].
- An esbuild metafile has paths and sizes but no versions [V].
- A `require('pkg/package.json')` in the source inlines the name and version [V].
- retire.js publishes its signature set as JSON under Apache-2.0; it covers
  about 78 libraries, mostly browser-oriented [V].
- Some build tools can write a manifest into the ZIP for scanners
  (`serverless-esbuild`'s `bundledManifest`, the CycloneDX esbuild plugin) [V].
- CDK's `NodejsFunction` with `nodeModules` copies the project's whole lockfile
  into the asset, so a lockfile cataloger over-reports [V].
- Research on fingerprinting libraries inside bundles exists (function-level
  fingerprints, plagiarism-style matching) [S]; nothing off the shelf and
  offline was found. Webpack and rollup residue was not tested [U].

**Answer to the open question:** we can reliably *flag* a bundle, usually
recover *names* from an unminified one, and recover *versions* only in special
cases. Full version recovery from a minified bundle is not achievable in MVP1.
The design is tiered:

1. **Detect** (always): bundler runtime helpers, path comments, the
   licence-comment block, a `.map` file, size and shape.
2. **Recover names** where residue allows. Reported as components with unknown
   version. They are not matched, and are never called clean.
3. **Recover versions** from pnpm paths, inlined `package.json` objects,
   banner versions and retire.js signatures. By decision these are matched
   against the database and produce findings marked `inferred` with the method.
4. **Read a shipped manifest** if present (SBOM file, bundled lockfile), marked
   `declared-only`: it states intent, not what is in the bundle.
5. **Say how to fix it:** ship a manifest, or stop minifying.

### Stripped Python

- Syft's Python cataloger needs `dist-info` or `egg-info` metadata, or a
  requirements or lock file. With metadata removed, the package disappears
  with no error and no unknown [V].
- `serverless-python-requirements` with `slim` removes `dist-info` by default [V].
- Detector: enumerate importable top-level entries under each search root,
  subtract everything owned by a metadata `RECORD` or `top_level.txt`, and
  classify the remainder as first-party or third-party using a module-name map
  of popular packages, the presence of extension modules, and version
  constants. Name recovery should be good for popular packages; a recovered
  version is medium confidence at best. This design is untested [U].

### Shaded jars

- Syft reads the manifest and every `META-INF/maven/**/pom.properties` in a
  jar, and nested jars [V].
- Neither maven-shade nor Gradle Shadow excludes `META-INF/maven` by default,
  so shaded dependencies often keep their coordinates [V from source, no build
  run]. The gap is dependencies that never carried descriptors, user filters
  that strip them, `minimizeJar`, and ProGuard or R8 output.
- Detector: compare class package roots against discovered coordinates; flag
  unattributed roots and known relocation prefixes. First-party multi-module
  code will cause some false positives. Untested [U].

### Opaque binaries

- Go build info survives `-ldflags "-s -w"` [V]. Syft reads it, and handles
  some UPX-packed Go binaries [V].
- Rust dependencies are readable only if built with `cargo-auditable` [V].
- GraalVM native images embed an SBOM only in Oracle GraalVM [V].
- PyInstaller and Node single-executable applications have no Syft handling;
  both have recognisable markers we can flag [V].
- Detector: Syft's executable-without-package signal, sub-classified by our own
  marker checks.

### Other blind spots the tool must report

Nested archives beyond the depth limit; symlinks (recorded, never followed);
encrypted entries; unsupported compression; files outside any runtime search
path in a layer; a runtime whose precedence is not modelled; runtime-provided
libraries.

---

## 7. Untrusted input

Limits are enforced by `internal/archive` before any other package sees a byte.
Exceeding one is an error with its own exit code, never a partial result.

| Threat | Control |
|---|---|
| Path traversal, absolute paths, drive letters | Reject the entry; extraction goes through a directory-rooted API (`os.Root`), so a missed case cannot escape |
| Symlinks and hard links | Never created; recorded as a blind spot |
| Zip bomb by ratio | Per-entry and whole-archive ratio caps, counted on bytes actually written, not on declared sizes |
| Zip bomb by overlap or quoted entries | Reject overlapping local-file ranges and duplicate names |
| Entry flood | Cap on entry count |
| Total size | Cap on total uncompressed bytes across function and layers. Lambda's own quota is 250 MB unzipped [R], which gives a natural default with headroom |
| Nested archives | Depth cap; a shared byte budget across all levels; beyond the cap the archive is flagged, not opened |
| Too many layers | More than five is a warning by default (Lambda's limit [R]) |
| Device files, odd modes | Regular files and directories only; modes normalised |
| Case-insensitive collisions | Detected and reported |
| Resource exhaustion in parsers | Syft is given a directory, never an archive, with its nested-archive settings set explicitly; fuzzing on our own parsers |

Default values are an ADR. All are configurable upward by flag and reported in
the output header.

---

## 8. Milestones

Each milestone ends in a merged pull request. Timeboxes are working days of
focused effort and are estimates.

| # | Milestone | Definition of done |
|---|---|---|
| M0 | **Repository bootstrap** | Licence, README stub, `SECURITY.md`, contribution rules, ADR template and ADR-0001; CI running lint, tests, `actionlint`; dependency-update bot configured and shown to see every pinned dependency; branch protection on `main` |
| M1 | **Spike A: engines and blind spots** (5 days, [section 9](#9-first-spike)) | Written report with measurements; go, no-go or redirect decision recorded as ADRs; spike code deleted or quarantined |
| M2 | **Runtime model** | The runtime model data file written with one citation per rule; documented rules from section 5 first, every unsettled case mapped to `ambiguous`; identifiers for current and deprecated runtimes accepted, deprecated ones flagged. **Spike B** (the manual precedence experiment) runs in parallel, any time before M5, and blocks nothing: when its results arrive they are added as rules citing the experiment, with matching fixtures. |
| M3 | **Safe ingestion** | `internal/archive` with every control in section 7; fixture generator; every malicious fixture rejected with the right error; fuzz targets running in CI; no cataloging code yet |
| M4 | **Inventory with attribution** | `scan --output json` lists packages per origin for Python, Node.js and Java clean and layered fixtures; engine versions in the header; no network use, proven by test |
| M5 | **Resolution** | Shadowed and collision fixtures produce the expected `loaded`, `shadowed`, `ambiguous` and merge-collision labels for all three runtimes; unmodelled runtimes say so. Uses spike B's results if they exist; otherwise ships the documented rules and lists the unsettled cases in the documentation |
| M6 | **Blind spots** | Bundled, stripped, shaded and binary fixtures are each flagged; recovered names and inferred versions carry their method; a scan with blind spots reports `complete: false`; false-positive rate on clean fixtures within the threshold set by spike A |
| M7 | **Matching and database** | `db update`, `db import`, `db status`; findings against the test database match golden files; scan refuses to run without a database; staleness handling |
| M8 | **Outputs and policy** | Table, JSON (versioned schema) and SARIF (validated against the 2.1.0 schema); documented exit codes; a scan with blind spots exits non-zero with its own "incomplete" code by default, with a flag to opt out; OpenVEX suppression with tests for the alias gap |
| M9 | **Release** | Reproducible static builds for linux and macOS on amd64 and arm64; signed artifacts, provenance and an SBOM, verified by a documented offline procedure; user documentation; `v0.1.0` tagged through a human-approved release gate |

M3 comes before any cataloging so that the limits exist from the first commit
that opens an archive. M1 gates everything after it.

---

## 9. First spike

**Timebox:** five working days. If it is not conclusive by then, that is itself
a finding and the default is to stop.

### Part 1: engines (question 1)

Build a throwaway binary that imports Syft and Grype, catalogs a directory and
matches against a test database, with updates disabled.

Measure and record:

- stripped static binary size for linux/amd64 and arm64;
- the list of linked modules, and whether the AWS SDK, container-registry and
  signing packages are linked or eliminated;
- how many lines of adapter code touch Grype types;
- the advisory count a dependency scan reports for that binary (read from CI;
  the scanner cannot run in the development container);
- whether the test-database helper works from outside Grype's module;
- whether the scan makes any network attempt, with networking denied.

**Fall back to shelling out** (and return the "single binary" decision to the
maintainer) if any of these holds:

- the binary exceeds about 120 MB stripped;
- offline, update-free operation needs unexported or patched Grype code;
- the test database cannot be built without copying Grype internals.

### Part 2: blind spots (question 3)

Build a corpus of at least 30 artifacts with real toolchains at pinned
versions: esbuild, webpack and rollup, minified and not, npm and pnpm layouts,
with and without source maps; CDK and SAM defaults; pip installs with and
without metadata, and a `slim` build; maven-shade and Gradle Shadow jars with
and without relocation; a Go, a Rust and a PyInstaller binary; and at least ten
clean artifacts. Record the ground-truth package list for each.

Prototype the detectors as scripts and measure, per category: detection recall,
false positives on the clean artifacts, the share of package names recovered,
and the share of versions recovered.

### Kill criteria

Stop the project, or redirect it, if after the spike:

1. **Detection is not trustworthy.** Recall below 95% on the blind-spot
   artifacts, or more than 5% of clean artifacts flagged. A blind-spot warning
   that is often wrong or often missing is worse than none, because it is the
   one output users cannot check for themselves.
2. **First-party and third-party code cannot be told apart** in stripped
   Python or shaded jars without a per-project allow-list. Then every real
   project is flagged and the signal is noise.
3. **The honest output for the default toolchains is no better than the
   existing pipeline.** For CDK-default, SAM-default and `slim` artifacts, the
   prototype must say something true and useful where `syft | grype` says
   "no vulnerabilities". If all three differentiators together amount to a
   warning line, the right deliverable is not a new tool.

**Why stopping would be right in that case:** layer precedence and attribution
alone are a few hundred lines over the existing tools, and prior art
(`lasa`) already covers part of that ground. Blind-spot detection is the
differentiator nobody else has. If it cannot be made credible, the remaining
value does not justify a project that must re-release every few weeks to keep
up with its engines' dependency advisories.

**The redirect option:** contribute bundle and stripped-metadata detection to
Syft's unknowns upstream, and publish the precedence model as documentation
plus a small wrapper script.

**What is already known going in:** full version recovery from minified bundles
will not meet any reasonable bar. The spike is not testing that. It tests
whether "flag reliably, recover names where possible, say how to fix it" is
credible and useful.

---

## 10. Fixtures and tests

### Fixture matrix

| Fixture | Python | Node.js | Java | What it proves |
|---|---|---|---|---|
| Clean | function with `dist-info` packages | `node_modules` with `package.json` | function `lib/*.jar` with `pom.properties` | Baseline inventory; `complete: true` |
| Layered | package only in a layer, both layer path forms | package in `nodejs/node_modules` and in `nodejs/nodeXX/node_modules` | jar in `java/lib` | Attribution to the right layer |
| Shadowed | same package, different versions, in function and layer; and in two layers | same, plus a nested `node_modules` copy | same class in function jar and layer jar; two jars in `lib` | `loaded`, `shadowed`, `ambiguous`; merge collision |
| Bundled | zipapp or vendored tree | esbuild-style and webpack-style, minified and not, with and without a map | n/a | Bundle flagged; names recovered where expected |
| Stripped | packages without `dist-info`; with orphaned extension module | `node_modules` with `package.json` files removed | shaded jar without descriptors; with relocation | Flagged; never clean |
| Nested | wheel inside the ZIP | tarball inside the ZIP | jar in jar in ZIP, at and beyond the depth cap | Depth handling; over-cap flagged |
| Opaque binary | PyInstaller-marked ELF | single-executable-marked ELF | native-image-like ELF | Flagged with sub-class |
| Malicious | runtime-independent: traversal names, absolute paths, symlink entries, overlapping entries, extreme ratio, entry flood, deep nesting, lying sizes, duplicate and case-colliding names, encrypted entry, unknown compression method | | | Rejected with the right error; nothing written outside the temp directory |

### How fixtures are generated

- **Synthetic fixtures, used by required checks.** A Go generator writes each
  ZIP from a declarative description: fixed timestamps, sorted entries, fixed
  compression settings, so output is byte-identical on every run. The
  repository holds the generator and a checksum per fixture, not the binaries.
  Packages have fixture-only names and versions that the test database knows.
  Bundles and binaries are small hand-written files carrying the same markers
  real tools leave.
- **Malicious fixtures** are generated at test time and never committed as
  files, so the repository holds no archive that is dangerous to open.
- **Real-toolchain corpus, used by the spike and a scheduled job.** Built by
  pinned bundlers and package managers from lockfiles. It needs package
  registries, so it is not part of required checks. It exists to catch
  synthetic fixtures drifting away from what real tools emit.

### Test strategy, offline

Checked from the development container on 2026-12-18: the Go module proxy is
reachable, so dependencies download normally; the Grype database host, the
vendors' documentation sites and container registries are not [V]. Therefore:

- **Required checks need no network beyond module download.** Unit tests,
  golden-file tests for all three outputs, the fixture matrix end to end
  against the generated test database, and fuzz targets with a committed corpus.
- **Offline is asserted, not assumed.** One test runs a full scan with the
  HTTP transport replaced by one that fails the test on any dial; CI repeats it
  in a network namespace with no interfaces.
- **Determinism.** Fixed database build time, sorted output, no wall-clock
  values in golden files.
- **Not runnable in the development container:** the real-database job, the
  real-toolchain corpus where it needs registries beyond npm and PyPI, any
  container-based check, and vulnerability scanning of our own binary. Those
  run in CI and their results are read from there.
- **Linting:** `golangci-lint` and `actionlint` locally before every push.

### Dependencies and their update path

Every pinned thing gets an update path in the change that adds it: Go modules,
CI actions pinned by commit, the vendored SARIF schema, the retire.js signature
file if adopted, and the pinned real database for the scheduled job. Syft and
Grype are updated together, since Grype pins Syft exactly [V]. Which updates
merge themselves and which wait for a person is written down in M0.

---

## 11. ADR list

| # | Title | Question it answers |
|---|---|---|
| 0001 | Record architecture decisions | What format and process do we use? |
| 0002 | Go, single static binary | Why this language and shipping form, and what does it rule out? |
| 0003 | No AWS connectivity in MVP1 | What exactly is excluded, and how is that enforced structurally? |
| 0004 | Syft and Grype as libraries or binaries | Which, given size, API stability and inherited advisories? |
| 0005 | Engine update cadence | How fast do we follow upstream releases, and who does it? |
| 0006 | Untrusted archive limits | Which limits, what defaults, and what happens on breach? |
| 0007 | Catalog per origin, then resolve | Why not catalog a merged tree? |
| 0008 | Runtime precedence model | What are the rules per runtime, how sure are we, and what do we do when unsure? |
| 0009 | Blind-spot taxonomy and semantics | What counts as a blind spot? Records the decision that blind spots fail the scan by default |
| 0010 | Inferred findings | Records the decision to match heuristically recovered versions and label them `inferred`; which methods qualify? |
| 0011 | Database lifecycle | How are update, import, staleness and offline handled? |
| 0012 | Test determinism | Why a generated test database and synthetic fixtures? |
| 0013 | Findings model and JSON schema versioning | What is stable output, and how does it evolve? |
| 0014 | SARIF mapping | How do origin, resolution and blind spots map to SARIF? |
| 0015 | OpenVEX scope | Package-level only, or origin-scoped statements? |
| 0016 | Exit codes and CI gating | Which outcomes fail a build; baseline comparison deferred past MVP1 |
| 0017 | Release signing, provenance and SBOM | Which mechanisms, and how does a user verify offline? |
| 0018 | Licence | Records Apache-2.0, and checks compatibility with everything we link |
| 0019 | Extension seams | Where do fetchers, enrichment and other runtimes attach? |

---

## 12. Risks and unknowns

### Risks

| Risk | Effect | Mitigation |
|---|---|---|
| Blind-spot detection is not credible | The project's main reason to exist goes | Spike A with kill criteria, before any product code |
| Precedence rules are undocumented or wrong | Wrong "loaded" labels, the worst kind of error for this tool | Rules as cited data; `ambiguous` when unsure; spike B before M5 |
| Engine churn | A release every few weeks to stay clear of inherited advisories; Grype API or database schema breaks | Adapter packages; automated updates; ADR-0005 |
| Binary carries code that contradicts the "no AWS" message | Credibility | Measure in the spike; document honestly; exclude if possible |
| Hostile archives | Compromise or denial of service of CI runners | Limits first; rooted extraction; fuzzing; Syft never sees an archive |
| A closer competitor appears, or `lasa` grows | Less differentiation | Lead with blind spots and precedence |
| Database licence is unclear | Cannot bundle the database | Do not redistribute; users download it |
| False sense of safety | Users read "no findings" as safe | `complete: false`, a distinct exit code, a standing note on runtime-provided libraries |

### Not verified

- **No AWS or Anchore documentation page was read live.** Section 5 rests on
  stored copies up to six weeks old; several were summaries, and two AWS pages
  were read through regional-path copies.
- Not stated by any page read: which layer wins on a path collision; the order
  of the two Python layer directories; Java precedence between function and
  layers; ES module behaviour with `NODE_PATH`; where the bundled Node.js SDK
  lives; symlink, case and file-versus-directory behaviour.
- Grype database archive retention, current size, and the licence of its
  contents.
- Whether Syft's v1 stability statement covers its Go API.
- Grype sub-package API changes over the last year; only top-level entry
  points were compared.
- The number of advisories currently open in Syft's and Grype's dependency trees.
- Syft and Grype run-time behaviour generally. Their code was read, not run:
  unknowns output, nested-archive limits, VEX matching for directory sources,
  environment variable names.
- JavaScript recovery rates beyond one esbuild sample; webpack and rollup
  residue; the SAM and Serverless Framework source-map defaults.
- Shade and Shadow retention of Maven descriptors under relocation.
- The stripped-Python and shaded-jar detector designs.
- The academic bundle-fingerprinting results.
- The exact SPDX identifier for deepscan's licence.
- That the Go vanity path `src.agwa.name/deepscan` resolves to the GitHub
  repository read; inferred from its `go.mod` and README.

---

## 13. Prerequisites that are the maintainer's

1. **Repository.** `tmatens/lambda-sca` exists and is private. It needs branch
   protection on `main` and a decision on when it becomes public. Before that
   flip, review `docs/research/` and this plan for anything that should not be
   published.
2. **Name.** `lambda-sca` is settled. A quick check found no project of that
   exact name on PyPI or npm and none prominent on GitHub; a trademark check
   and any package-manager names you intend to claim are yours.
3. **Employer open-source clearance**, before the repository is public and
   before any release.
4. **Licence: decided, Apache-2.0**, subject to employer clearance (item 3).
5. **Platforms: decided**, linux and macOS on amd64 and arm64; Windows later.
6. **Access for spike B (yours):** an AWS account in which to run the five
   tests in the research note by hand, any time before M5. Without it, M5
   ships the documented rules only ([section 5](#5-layer-and-precedence-rules)).
7. **Automation access:** Workflows write on the repository is granted for
   CI and the release workflow; the protected release environment with a
   human approval step is yours.
8. **Kill thresholds: agreed as proposed** in section 9. If spike A misses
   criterion 1, the project does not stop: it takes the fallback (detect
   bundles, no name or version recovery), records the result in an ADR, and
   continues. Criteria 2 and 3 still stop work for a decision.
9. **Baseline comparison gate: after MVP1.** MVP1 gates on severity and
   blind spots, with OpenVEX for suppressions.
10. **Release tagging is yours.** The release workflow is built and
    snapshot-tested; you push the signed `v0.1.0` tag and approve the release
    environment.
