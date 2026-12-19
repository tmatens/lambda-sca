# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- GitHub Actions named in workflow files that a package ships, such as a
  gem's `.github/workflows`, are no longer reported as packages, with their
  advisories. Lambda never runs them (ADR-0021).

## [0.2.0] - 2026-12-19

### Added

- Layer resolution for Ruby (ADR-0008). A gem installed once in the
  function's `vendor/bundle/ruby/X.Y.0` or a layer's `ruby/gems/X.Y.0`
  is `loaded`. Several copies of one gem are `ambiguous`, because RubyGems
  picks among them by version. Gems installed for another Ruby version are
  `ambiguous`. Before, every gem was `not-modelled`.

### Fixed

- The gemspec inside an installed gem's own directory is no longer reported
  as a second copy of the gem. When its version is computed in code, it
  appeared as a package with version `UNKNOWN`.
- Two copies of a package in one layer's directory, such as a gem built for
  two platforms, were labelled a merge collision between two layers.

- Installed Ruby gems are reported with `installed` evidence instead of
  `declared`: a gemspec under a `specifications/` directory is the record
  RubyGems writes on install. Their `Gemfile.lock` entries are dropped as
  duplicates, as `requirements.txt` entries already were for Python.
- PHP packages installed by Composer are read from
  `vendor/composer/installed.json`, with `installed` evidence. Before, only
  `composer.lock` was read, so the packages of a function deployed without
  it were not inventoried. Syft reads that file only in container images by default.
- Packages from `cargo auditable` metadata in Rust binaries, and from
  installed Perl modules, are labelled `installed`.

- `docs/verifying-releases.md` pins the Go toolchain for a rebuild. With
  any other Go version, a newer one included, the rebuilt binary differs.

## [0.1.0] - 2026-12-19

First release.

### Added

- A `packed-archive` blind spot, at `possible` confidence, for a tar archive
  in which no package was identified, such as a Python sdist in a layer.
  Its content is not scanned, and it was not reported at all before.

- `--accept-blind-spot PATH` or `ORIGIN:PATH`: accept a reviewed blind spot,
  so it stays in the report but no longer makes the scan incomplete
  (ADR-0009). Blind spots covered by a lockfile or accepted are suppressed in
  SARIF.
- `lambda-sca version` and `lambda-sca help`.
- Safe archive ingestion (`internal/archive`): every limit in ADR-0006,
  extraction through `os.Root`, nested archives checked without extraction.
- Runtime model (`internal/runtime`): every current and deprecated Lambda
  runtime identifier, search roots and documented precedence rules for Python,
  Node.js and Java, each with its citation (ADR-0008).
- `lambda-sca runtimes` lists accepted runtime identifiers.
- Blind-spot detection (`internal/blindspot`, ADR-0009): bundled JavaScript,
  Python without metadata, shaded jars, opaque binaries, skipped links and
  unreadable archives, each with a confidence, the signals that fired, any
  packages recovered, and a remediation hint.
- `lambda-sca scan` with table, JSON and SARIF output, OpenVEX suppressions,
  and documented exit codes (ADR-0013 to ADR-0016).
- `lambda-sca db status`, `db update` and `db import`.
- `--lockfile`: match the packages a bundle was built from, and treat the
  function's bundled-JavaScript blind spots as covered.

### Changed

- The table output fits an 80-column terminal better: rows show `layer N`
  and the header lists layer names once, remediation hints are printed and
  wrapped instead of pointing at the JSON, blind-spot rows name the
  recovered packages, findings that can fail the scan are listed before
  shadowed and VEX-covered ones, and a summary line counts each.
- A binary built from source reports the version Go recorded instead of
  `dev`: the module version for `go install`, or a pseudo-version naming the
  commit (and `+dirty`) for a build from a checkout. `lambda-sca version`
  and the report header both show it. Release builds are unchanged.
### Documentation

- README: building from source (`CGO_ENABLED=0`), where the vulnerability
  database lives and how large it is, how its age is measured, keeping it
  fresh in CI, the lockfile file-name rule and `--layer NAME=PATH`.
- ADRs 0005 (engine update cadence), 0007 (catalog per origin), 0011
  (database lifecycle) and 0012 (test determinism), which other documents
  already cited.
- `AGENTS.md` and `docs/MAINTAINING.md`.

### Fixed

- A Go binary built with `GOEXPERIMENT` set, such as a FIPS build
  (`X:boringcrypto`) or a binary from a distribution toolchain, had its
  standard library version recorded as `go1.26.1-X:nodwarf5`. No advisory
  range matched that version, so every Go standard-library vulnerability was
  missed. A binary built with go1.26.1 matched 48; the same version with
  the suffix matched none. The suffix is now dropped before matching.

- Packages in a Lambda extension (a file in a layer's `extensions/`
  directory, which Lambda starts in its own process) were `ambiguous`,
  outside every documented search path. They are now `loaded`, citing the
  extensions documentation, and do not shadow or get shadowed by the
  function's packages.
- A Node.js package in a layer was labelled `shadowed` whenever the function
  shipped its own copy, so its findings never gated. Node resolves
  `require()` from the requiring package's directory first, so another layer
  package that depends on it loads the layer's copy. It is now `ambiguous`
  unless no other package in the layers could require it.

- Native extensions of Ruby gems that were identified, such as
  `protobuf_c.so` in google-protobuf and `bigdecimal.so` in bigdecimal, were
  reported as `opaque-binary` blind spots, so every Ruby layer with a native
  gem made the scan incomplete. The gem cataloger records only a gem's
  specification; files in that gem's `gems/` and `extensions/` directories
  are now owned by it (ADR-0009). The OpenTelemetry Ruby layer had such
  libraries.
- Python packages installed with legacy `.egg-info` metadata were reported as
  `stripped-python` blind spots, made the scan incomplete, and had every
  finding reported twice (installed and inferred). `installed-files.txt`
  was read against the wrong directory, a Python tag in the name
  (`PyYAML-5.3-py3.12.egg-info`) was taken as part of the name,
  `top_level.txt` was not used, and the single-file distutils form was not
  recognised.
- The JSON report's `limits` object used Go field names (`MaxTotalBytes`)
  where every other key is camelCase. It now uses `maxTotalBytes`,
  `maxEntries`, `maxNesting` and so on. No release had shipped schema 1.0,
  so `schemaVersion` stays `1.0`.
- File names in an archive that differ only in case were detected but never
  reported. Each origin in the JSON report now lists them under
  `caseCollisions`.
- Identical package copies at the same relative path in two origins (a
  layer attached twice, or a layer repeating the function's `node_modules`)
  shared one engine package ID, so every finding went to the last copy and
  the others, including a loaded function copy, showed none. Each copy now
  carries its findings.
- `--max-total-bytes`, `--max-entries` and `--max-nesting` with a zero or
  negative value exited 10 with a Go struct dump. They now exit 2 with a
  message naming the flag. An exceeded limit that a flag can raise names
  that flag.
- A function deployed as one jar, holding its own classes and one shaded
  dependency with `META-INF` stripped, scanned clean and exited 0; log4j-core
  2.14.1 shaded this way went unreported. Two package roots with no Maven
  descriptor in a function jar are now a `shaded-jar` blind spot, and the
  scan exits 3.
- Ordinary Java libraries were reported as high-confidence `shaded-jar` blind
  spots, which made the scan incomplete: kotlin-stdlib (its `kotlin.*`
  packages counted as separate projects) and libraries that vendor a
  dependency under their own package (jackson-core, OpenTelemetry). The
  first is no longer flagged; the second is `possible`, sub-kind
  `vendored-in-library`.

- An archive holding two files whose names differ only in case (`Mod.py` and
  `mod.py`) failed with exit 10 on a case-insensitive file system, the macOS
  default. The second file is now a `name-collision` blind spot and the scan
  exits 3; Lambda's file system holds both, so the scan says one was not
  seen.
- `mergeCollision` was set on every copy of a package when two layers
  installed it into the same directory, including the function's copy and
  layer copies under other directories. It is now set only on the layer
  copies that collide.
- `db import` problems:
  - it exited 5 for every failure; a URL now exits 2, and a missing,
    unreadable, wrong-format or corrupt file exits 4 with a message that
    says which;
  - it accepted `--db-dir` only before the file;
  - it left a `tmp-v6-import*` directory behind after a failed import.
- `db status` with a negative `--max-db-age` reported the database as
  `fresh`; it now says the age is not checked. The help now says that 0
  means the 120-hour default.
- `db status` and `db update` ignored extra arguments; they are now usage
  errors.
- A package read from inside a wheel, egg or tarball listed the archive's
  path once per file read, so `locations` held the same path two or three
  times. Each location is now listed once.

- A package inside a tar archive, such as an npm tarball cached under
  `node_modules/.cache`, was placed on the search path by where the
  archive sat. It made the installed copy of the same package `ambiguous`
  instead of `loaded`. No runtime loads from a tar archive, so such a copy is
  now off every search path: still `ambiguous` and gating, with a reason
  that says so, and the installed copy is `loaded`.

- JSON output wrote `null` for an empty `engines`, `origins`, `packages`,
  `findings` or `blindSpots` array; it now writes `[]`.
- SARIF `artifactLocation.uri` values were not percent-encoded, so a path
  with a space, `#`, `%` or `?` was not a valid URI reference.
- Two layers with the same name (the same file attached twice, two files
  with one base name, or a layer named like the function archive) were
  merged in the report and in SARIF fingerprints. This is now a usage error
  that asks for `--layer NAME=PATH`.

- SARIF output for a scan with no findings and no blind spots wrote
  `"rules": null`, which is not valid SARIF 2.1.0. It now writes `[]`, and CI
  validates a golden SARIF file for an empty scan.
- A missing or malformed `--vex` file exited 2 (usage error); it now exits 4
  (input rejected) like a missing archive, and a file that is not JSON says
  so instead of printing a raw parser error.
- Errors for a missing function or layer archive say which one is missing.
- With `--db-dir`, the "no database" and "too old" errors suggested
  `db update` without `--db-dir`, so following the hint filled the default
  directory and the scan failed again. They now name the directory searched
  and repeat the flag.
- `lambda-sca db -h`, `db --help` and `db help` printed "unknown subcommand";
  they now print the `db` usage. Unknown `--fail-on` and `--output` values list
  the accepted ones.
- A shared library whose ELF package note identifies its RPM was still
  reported as an `opaque-binary` blind spot, making the scan incomplete
  although the package had been identified and matched. Files a cataloger
  attributes to a versioned package are no longer blind spots (ADR-0009).
  The public AWS SDK for pandas layer had two such libraries.
- A copy outside every search path, such as `setuptools/_vendor/packaging`,
  was labelled `shadowed` when an installed copy of the same package
  existed, but `ambiguous` when it did not. It is now `ambiguous` in both
  cases (ADR-0008), so a vulnerable vendored copy gates the scan.
- Native-library packages were labelled "outside every documented search
  path"; the reason now says that `LD_LIBRARY_PATH` searches the runtime
  image's own libraries first, which is why the copy is ambiguous.
- Native Windows executables, such as the `cli.exe` and `gui.exe` launchers
  setuptools ships, were reported as loaded packages named after the file
  with version `UNKNOWN`. Lambda never runs them; they are no longer
  inventoried (ADR-0021).
- Blind-spot detection read Python metadata without a `RECORD` file as no
  metadata, and missed packages shipped as bytecode only. Both occur in
  published layers.
- Hard links inside nested archives are summarised per archive instead of
  reported one by one.

[Unreleased]: https://github.com/tmatens/lambda-sca/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/tmatens/lambda-sca/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/tmatens/lambda-sca/releases/tag/v0.1.0
