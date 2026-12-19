# 0009. Blind-spot taxonomy and semantics

- Status: accepted
- Date: 2026-12-18

## Context

A scanner that finds no vulnerabilities in a bundled or stripped artifact is
not reporting a clean artifact; it is reporting that it saw nothing. Spike A
measured that every bundled artifact built with common Lambda toolchains,
including CDK-style and SAM-style defaults, carries no package metadata at all
(docs/spikes/2026-12-18-spike-a.md). The maintainer decided that blind spots
fail the scan by default.

## Decision

Kinds of blind spot:

| Kind | Meaning |
|---|---|
| `bundled-js` | JavaScript produced by a bundler or minifier, outside `node_modules` |
| `stripped-python` | Third-party Python code with no `dist-info` metadata |
| `shaded-jar` | A jar whose classes were merged or relocated without the Maven descriptors that identify them |
| `opaque-binary` | A native executable or library with no metadata a cataloger reads (PyInstaller, Node single-executable, Rust without cargo-auditable, shared libraries) |
| `skipped-link` | A symlink, hard link or special file that extraction refused to create |
| `name-collision` | A file the scanning machine's file system could not hold beside another whose name differs only in case or Unicode normalisation (macOS by default); Lambda's file system holds both |
| `unreadable-archive` | A nested archive that could not be read |
| `packed-archive` | A tar archive (a Python sdist, a vendored tarball) in which no package was identified; always `possible`, because no runtime loads from one (added 2026-12-18) |

Each finding has a confidence:

- **high**: a signal that does not occur in hand-written code (a bundler
  runtime marker, `node_modules` paths, minification, a known PyPI import
  name, an extension module, relocated packages);
- **possible**: a signal that also fires on hand-written code. Today that is
  only a JavaScript file of 150 KB or more that is mostly code.

Semantics:

- A scan with any **high** finding reports `complete: false` and exits with
  the "incomplete" exit code (ADR-0016), unless the user opts out with a flag.
- **possible** findings are reported but do not make the scan incomplete,
  unless the user asks for that by flag.
- A finding can be suppressed per path, so a reviewed false positive does not
  fail every build. `--accept-blind-spot PATH` or `ORIGIN:PATH` (ORIGIN is
  `function` or a layer's display name; PATH is a `path.Match` glob, where
  `*` does not cross `/`) marks matching blind spots `coveredBy:
  "accepted:<pattern>"`: they stay in every output, SARIF carries them as
  suppressed, and they do not make the scan incomplete. A pattern that
  matches nothing is reported as a warning, so acceptances for content that
  has gone do not linger. OpenVEX was considered and rejected for this: its
  statements are about a vulnerability in a product, and a blind spot is
  neither.
- Every finding carries a remediation hint: how to make the content visible
  (ship the source map, keep `dist-info`, keep `META-INF/maven`, build with
  cargo-auditable).
- Packages recovered from a blind spot are matched and labelled inferred
  (ADR-0010).
- A file that a cataloger attributes to a package with a known version is
  not a blind spot, whatever its format. Shared libraries built by Fedora
  and Amazon Linux 2023 carry an ELF `.note.package` naming their RPM; Syft
  reads it, the package is matched, and the file is not reported as an
  `opaque-binary` (added 2026-12-18, after the public AWS SDK for pandas
  layer exited 3 for two libraries whose package was already identified).

## Consequences

- Most Node.js functions built with a bundler fail by default until the user
  ships a source map, scans the lockfile, or suppresses the finding. That is
  the point, and the README says so up front.
- The detectors are heuristics. The corpus that measures them
  (`eval/corpus`, measured weekly by `evaluate.yml`) must grow from user
  reports: a false positive becomes a clean corpus case.
- Small pure-Python packages missing from the curated import-name list are
  not detected. The list is data with an update path
  (`internal/blindspot/data/README.md`).

## Amendment, 2026-12-18: files of identified Ruby gems

The gem cataloger records only an installed gem's specification,
`<prefix>/specifications/<full-name>.gemspec`, not the files the gem
installed. When that specification is identified with a known version, the
files under `<prefix>/gems/<full-name>/` and
`<prefix>/extensions/<arch>/<abi>/<full-name>/` belong to the gem and are not
blind spots, in the same way that the files a Python `RECORD` lists belong to
their distribution. The rule is derived from the identified specification
alone: a library in a gem directory with no identified specification under
the same prefix is still reported. It was added after the OpenTelemetry Ruby
layer exited 3 for the native extensions of google-protobuf and bigdecimal,
both of which had been identified and matched.
## Amendment, 2026-12-18: shaded function jars

A jar in `lib/` is flagged `shaded-jar` when its classes span three or more
top-level package roots with fewer Maven descriptors than roots; the
cataloger identifies an ordinary library jar by its manifest and file name.
A function deployed as one jar is extracted into `/var/task`, where nothing
identifies loose classes, so there two roots with no descriptor at all are
enough. Desktop testing found the gap: log4j-core 2.14.1's classes shaded
into a function jar with `META-INF` stripped produced a clean report and
exit 0. A function whose own code spans two roots is a false positive that
`--accept-blind-spot` can record.

A package root is the first two segments of a package that starts with a
domain or shared namespace (`com.fasterxml`, `javax.servlet`) and the first
segment otherwise (`kotlin`, `okhttp3`), so kotlin-stdlib is one project, not
one per `kotlin.*` package. A jar in `lib/` whose only signal is packages
relocated under its single root, with at most one descriptor, is a library
vendoring a dependency (jackson-core and FastDoubleParser, OpenTelemetry and
JCTools): it is reported at `possible` with sub-kind `vendored-in-library`,
so it shows without failing every scan that uses the library. The
OpenTelemetry Java agent layer 0.23.0 produced four `high` findings on
ordinary libraries before this change, and three `possible` after it.
