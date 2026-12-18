# Research: Lambda layer resolution and Anchore library/database facts

Date gathered: 2026-12-17
Purpose: answer the open questions in the lambda-sca planning prompt about
layer precedence, runtime search paths, supported runtimes, and the
Syft/Grype library and database behaviour.

## How to read this

- Every page was read through a fetch tool that returned a **stored copy**,
  not a live read. The copy date is given per page. Copy dates range from
  2026-11-05 to 2026-12-17.
- Pages marked **(summarised)** came back as a tool summary. Quotes from those
  pages are as the tool reported them, not text read directly. Pages marked
  **(full text)** were read in full.
- Direct quotes are limited to one short excerpt per page. Everything else is
  paraphrased. Follow the URL for exact wording before relying on a sentence
  in an ADR.
- "Not stated" means the page was read and does not say it. It does not mean
  the behaviour is undefined.
- No AWS page shows a last-updated date. Anchore docs pages show
  "Last modified November 20, 2026" unless noted.
- AWS regional-path URLs (`/us_en/`, `/he_il/`, `/hi_in/`) served English
  text. They were used where the canonical URL could not be fetched.

## Summary of what the docs do and do not settle

| Question | Settled by docs? |
|---|---|
| Layer merge order follows attach order | Yes |
| Which layer wins on a path collision | **No** |
| Function package beats layers (Python, Node.js) | Yes |
| Layers beat runtime-included libraries (Python, Node.js) | Yes |
| Order of `/opt/python` vs `/opt/python/lib/python3.x/site-packages` | **No** |
| ES modules honouring NODE_PATH, and from which version | **No** (English pages) |
| Location of the bundled Node.js SDK | **No** |
| Java ordering across function classes, `lib/*.jar`, `/opt/java/lib/*.jar` | **No** |
| Java JAR order within the package `lib` directory | Yes (Unicode alphabetical, first wins) |
| Symlinks, case sensitivity, file-vs-directory collisions | **No** |
| Syft CLI and API stability from v1 | Yes (blog post) |
| Separate stability promise for the Syft or Grype Go libraries | **No** |
| Grype DB retention, current size, licence of contents | **No** |
| Syft `unknowns` config keys | Yes |
| Which output formats carry `unknowns` | Partly (syft-json shown; others not stated) |

Every "No" on the Lambda side needs an empirical test against real Lambda
before it becomes a rule in lambda-sca. That conflicts with MVP1's
no-AWS-connectivity rule only for the test fixtures' *design*; the tests
themselves can encode the observed behaviour once it has been measured once.

## A. AWS Lambda documentation

### 1. Two layers containing the same file path

No page states which layer wins.

- **adding-layers** (summarised, copy 2026-11-16)
  https://docs.aws.amazon.com/us_en/lambda/latest/dg/adding-layers.html
  - Quote: add order "is the order in which Lambda merges the layer content".
  - The console can change the merge order.
  - Collision winner: not stated.
  - Also: at most five layers; function plus all layers must fit the 250 MB
    unzipped quota; a function can keep using a layer version after it is
    deleted or after access is revoked, but a new function cannot use a
    deleted layer version.
- **chapter-layers** (full text, copy 2026-11-05)
  https://docs.aws.amazon.com/lambda/latest/dg/chapter-layers.md
  - Quote: "You can include up to five layers per Event Function."
  - Layer contents are extracted into `/opt`.
  - Layers work only with .zip functions, not container-image functions.
  - A layer can pin an SDK version; the function then uses the layer's copy
    over the runtime's.
  - Merge order and collisions: not stated.
- **packaging-layers** (summarised, copy 2026-11-06)
  https://docs.aws.amazon.com/lambda/latest/dg/packaging-layers.html
  - Collision, precedence, symlinks, case: not stated.
  - Layer paths table as reported:

    | Runtime | Path in layer ZIP |
    |---|---|
    | Node.js | `nodejs/node_modules` |
    | Node.js | `nodejs/node18/node_modules` (NODE_PATH) |
    | Node.js | `nodejs/node20/node_modules` (NODE_PATH) |
    | Node.js | `nodejs/node22/node_modules` (NODE_PATH) |
    | Python | `python` |
    | Python | `python/lib/python3.x/site-packages` (site directories) |
    | Java | `java/lib` (CLASSPATH) |
    | Ruby | `ruby/gems/3.4.0` (GEM_PATH) |
    | Ruby | `ruby/lib` (RUBYLIB) |
    | All | `bin` (PATH) |
    | All | `lib` (LD_LIBRARY_PATH) |

  - The table has no node24 or node26 row even though both runtimes are
    supported. Treat the table as incomplete.

### 2. Python search order

- **python-package** (full text, copy date not shown)
  https://docs.aws.amazon.com/he_il/lambda/latest/dg/python-package.md
  - `/var/task` (the unpacked deployment package) is searched first by default.
  - Quote: "Dependencies in your deployment package also have precedence over
    dependencies in layers."
  - A package-supplied copy of a runtime-included library beats the runtime's.
  - Layer dependencies are extracted to
    `/opt/python/lib/python3.x/site-packages` or `/opt/python`.
  - Both layer directories come before `/var/runtime` and
    `/var/lang/lib/python3.x/site-packages`.
  - **Which of the two `/opt` paths comes first: not stated.** The page names
    the site-packages path first in a sentence but gives no order.
  - Python 3.11: the SDK and its dependencies live in
    `/var/lang/lib/python3.11/site-packages`.
  - The page suggests printing `sys.path` to see the real order. That is the
    empirical test to run.
  - Lambda needs 644 on files and 755 on directories and executables.
- **python-layers** (summarised, copy 2026-11-28)
  https://docs.aws.amazon.com/en_us/lambda/latest/dg/python-layers.html
  - Requires a `python` directory at the ZIP root; a venv install produces
    `python/lib/python3.x/site-packages` instead.
  - `/opt/python`, search order, duplicates across layers: not stated.
- **configuration-envvars** (full text, copy 2026-11-30)
  https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.md
  - `PYTHONPATH` sample value: `$LAMBDA_RUNTIME_DIR`.

### 3. Node.js

- **configuration-envvars** (same page as above)
  - `NODE_PATH` sample value:
    `/opt/nodejs/node12/node_modules/:/opt/nodejs/node_modules:$LAMBDA_RUNTIME_DIR/node_modules`
  - The page says sample values reflect the latest runtimes, yet this one
    shows `node12`. Treat it as stale and measure `process.env.NODE_PATH`.
  - Other samples: `PATH` = `/usr/local/bin:/usr/bin/:/bin:/opt/bin`;
    `LD_LIBRARY_PATH` =
    `/var/lang/lib:/lib64:/usr/lib64:$LAMBDA_RUNTIME_DIR:$LAMBDA_RUNTIME_DIR/lib:$LAMBDA_TASK_ROOT:$LAMBDA_TASK_ROOT/lib:/opt/lib`;
    `GEM_PATH` =
    `$LAMBDA_TASK_ROOT/vendor/bundle/ruby/3.3.0:/opt/ruby/gems/3.3.0`.
  - `LAMBDA_TASK_ROOT` is the path to function code; `LAMBDA_RUNTIME_DIR` is
    the path to runtime libraries. No Java or CLASSPATH variable is listed.
- **nodejs-package** (summarised, English text, copy date not shown)
  https://docs.aws.amazon.com/hi_in/lambda/latest/dg/nodejs-package.html
  - Quote: "Dependencies in your deployment package also have precedence over
    dependencies in layers."
  - The NODE_PATH search is described as applying to both `import` and
    `require`. `/var/task` is searched first by default.
  - Layer dependencies are extracted to `/opt/nodejs/nodexx/node_modules`,
    which outranks the runtime-included libraries in
    `/var/lang/lib/node_modules`.
  - `/opt/nodejs/node_modules` and `/var/runtime/node_modules`: not mentioned
    in the search-path section.
  - Whether ES modules honour NODE_PATH, from which version, any workaround:
    not stated.
  - All supported Node.js runtimes include SDK v3. Its location: not stated.
- **nodejs-layers** (summarised, copy 2026-12-13)
  https://docs.aws.amazon.com/lambda/latest/dg/nodejs-layers.html
  - Layer ZIP must use `nodejs/node_modules` or `nodejs/nodeX/node_modules`.
  - The page's own example is an ES module layer (`"type": "module"`,
    `index.mjs`) imported by bare specifier, which implies ES modules load
    from layers, but the page does not say so or name a version.
  - NODE_PATH, function-versus-layer precedence, duplicates across layers:
    not stated.
- **lambda-nodejs** (full text, copy 2026-12-16)
  https://docs.aws.amazon.com/lambda/latest/dg/lambda-nodejs.md
  - Quote: runtimes "include a specific minor version of the AWS SDK for
    JavaScript v3".
  - The minor version varies by runtime version and Region. The page shows
    code to read it at run time.
  - From Node.js 20, Amazon CA certificates are at `/var/runtime/ca-cert.pem`.
  - ES modules and NODE_PATH, SDK location: not stated.
- **nodejs-handler** (full text, copy 2026-11-21)
  https://docs.aws.amazon.com/lambda/latest/dg/nodejs-handler.md
  - Covers `.mjs`/`.cjs` rules and `"type": "module"`.
  - NODE_PATH, ES modules from layers: not stated.

### 4. Java

- **java-package** (full text, copy 2026-12-04)
  https://docs.aws.amazon.com/lambda/latest/dg/java-package.md
  - Quote: "Lambda loads JAR files in Unicode alphabetical order."
  - Scope: the next sentence limits it to JAR files in the deployment
    package's `lib` directory. When several contain the same class, the first
    one is used. The statement sits in the Gradle packaging section.
  - The page gives a shell one-liner that finds duplicate classes across
    `lib/*.jar`. That is directly reusable as a blind-spot or shadowing check.
  - Ordering between function classes, the function's `lib/*.jar`, and
    `/opt/java/lib/*.jar`: not stated.
  - Maven builds use the Shade plugin (an uber-jar). A multi-release JAR must
    be placed in `lib` and zipped, or the manifest may be ignored.
- **java-layers** (summarised, copy date unknown)
  https://docs.aws.amazon.com/lambda/latest/dg/java-layers.md
  - Dependencies go in `java/lib` at the ZIP root, one JAR per dependency
    instead of an uber-jar.
  - `/opt/java/lib`, CLASSPATH, class loading order, "alphabetical": not
    stated.

### 5. Runtime identifiers

- **lambda-runtimes** (full text, copy 2026-12-17)
  https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.md

Supported:

| Name | Identifier | OS | Deprecation | Block create | Block update |
|---|---|---|---|---|---|
| Node.js 26 | `nodejs26.x` | AL2023 | Apr 30, 2029 | Jun 1, 2029 | Jul 1, 2029 |
| Node.js 24 | `nodejs24.x` | AL2023 | Apr 30, 2028 | Jun 1, 2028 | Jul 1, 2028 |
| Node.js 22 | `nodejs22.x` | AL2023 | May 30, 2027 | Jul 29, 2027 | Aug 31, 2027 |
| Python 3.15 | `python3.15` | AL2023 | Jun 30, 2029 | Jul 31, 2029 | Aug 31, 2029 |
| Python 3.14 | `python3.14` | AL2023 | Jun 30, 2029 | Jul 31, 2029 | Aug 31, 2029 |
| Python 3.13 | `python3.13` | AL2023 | Jun 30, 2029 | Jul 31, 2029 | Aug 31, 2029 |
| Python 3.12 | `python3.12` | AL2023 | Oct 31, 2028 | Nov 30, 2028 | Jan 10, 2029 |
| Python 3.11 | `python3.11` | AL2 | Jun 30, 2027 | Jul 29, 2027 | Aug 31, 2027 |
| Java 25 | `java25` | AL2023 | Jun 30, 2029 | Jul 31, 2029 | Aug 31, 2029 |
| Java 21 | `java21` | AL2023 | Jun 30, 2029 | Jul 31, 2029 | Aug 31, 2029 |
| Java 17 | `java17.al2023` | AL2023 | Jun 30, 2029 | Jul 31, 2029 | Aug 31, 2029 |
| Java 11 | `java11.al2023` | AL2023 | Jun 30, 2029 | Jul 31, 2029 | Aug 31, 2029 |
| Java 8 | `java8.al2023` | AL2023 | Jun 30, 2029 | Jul 31, 2029 | Aug 31, 2029 |
| Java 17 | `java17` | AL2 | Jun 30, 2027 | Jul 29, 2027 | Aug 31, 2027 |
| Java 11 | `java11` | AL2 | Jun 30, 2027 | Jul 29, 2027 | Aug 31, 2027 |
| Java 8 | `java8.al2` | AL2 | Jun 30, 2027 | Jul 29, 2027 | Aug 31, 2027 |
| .NET 10 | `dotnet10` | AL2023 | Nov 14, 2028 | Dec 14, 2028 | Jan 15, 2029 |
| Ruby 4.0 | `ruby4.0` | AL2023 | Mar 31, 2029 | Apr 30, 2029 | May 31, 2029 |
| Ruby 3.4 | `ruby3.4` | AL2023 | Mar 31, 2028 | Apr 30, 2028 | May 31, 2028 |
| Ruby 3.3 | `ruby3.3` | AL2023 | Mar 31, 2027 | Jul 29, 2027 | Aug 31, 2027 |
| OS-only | `provided.al2023` | AL2023 | Jun 30, 2029 | Jul 31, 2029 | Aug 31, 2029 |

Notes from the same page:

- Amazon Linux 2 reached end of life on June 30, 2026. AL2-based runtimes
  still get selected security patches until their deprecation dates.
- Node.js, Python and Ruby runtimes include an AWS SDK. Java and .NET are not
  listed as including one.
- Target launch months for upcoming runtimes: Ruby 4.1 March 2027; Java 29
  October 2027; Node.js 27 November 2027; Python 3.16 November 2027; .NET 12
  December 2027.
- The docs now use the name "Lambda Event Functions" for what were Lambda
  functions, and mention "Lambda Web Functions" and "customer-managed
  runtimes" as separate things. Functions on a customer-managed runtime report
  the `Runtime` value `custom`.

Deprecated:

- **runtime-support-policy** (full text, copy 2026-12-17)
  https://docs.aws.amazon.com/lambda/latest/dg/runtime-support-policy.md

| Name | Identifier | OS | Deprecation | Block create | Block update |
|---|---|---|---|---|---|
| .NET 8 | `dotnet8` | AL2023 | Nov 10, 2026 | Jul 29, 2027 | Aug 31, 2027 |
| .NET 9 (container only) | `dotnet9` | AL2023 | Nov 10, 2026 | N/A | N/A |
| Python 3.10 | `python3.10` | AL2 | Oct 31, 2026 | Jul 29, 2027 | Aug 31, 2027 |
| OS-only | `provided.al2` | AL2 | Jul 31, 2026 | Jul 29, 2027 | Aug 31, 2027 |
| Node.js 20 | `nodejs20.x` | AL2023 | Apr 30, 2026 | Jul 29, 2027 | Aug 31, 2027 |
| Ruby 3.2 | `ruby3.2` | AL2 | Mar 31, 2026 | Jul 29, 2027 | Aug 31, 2027 |
| Python 3.9 | `python3.9` | AL2 | Dec 15, 2025 | Jul 29, 2027 | Aug 31, 2027 |
| Node.js 18 | `nodejs18.x` | AL2 | Sep 1, 2025 | Jul 29, 2027 | Aug 31, 2027 |
| .NET 6 | `dotnet6` | AL2 | Dec 20, 2024 | Jul 29, 2027 | Aug 31, 2027 |
| Python 3.8 | `python3.8` | AL2 | Oct 14, 2024 | Jul 29, 2027 | Aug 31, 2027 |
| Node.js 16 | `nodejs16.x` | AL2 | Jun 12, 2024 | Jul 29, 2027 | Aug 31, 2027 |
| .NET 7 (container only) | `dotnet7` | AL2 | May 14, 2024 | N/A | N/A |
| Java 8 | `java8` | AL1 | Jan 8, 2024 | Feb 8, 2024 | Aug 31, 2027 |
| Go 1.x | `go1.x` | AL1 | Jan 8, 2024 | Feb 8, 2024 | Aug 31, 2027 |
| OS-only | `provided` | AL1 | Jan 8, 2024 | Feb 8, 2024 | Aug 31, 2027 |
| Ruby 2.7 | `ruby2.7` | AL2 | Dec 7, 2023 | Jan 9, 2024 | Aug 31, 2027 |
| Node.js 14 | `nodejs14.x` | AL2 | Dec 4, 2023 | Jan 9, 2024 | Aug 31, 2027 |
| Python 3.7 | `python3.7` | AL1 | Dec 4, 2023 | Jan 9, 2024 | Aug 31, 2027 |
| .NET Core 3.1 | `dotnetcore3.1` | AL2 | Apr 3, 2023 | Apr 3, 2023 | May 3, 2023 |
| Node.js 12 | `nodejs12.x` | AL2 | Mar 31, 2023 | Mar 31, 2023 | Apr 30, 2023 |
| Python 3.6 | `python3.6` | AL1 | Jul 18, 2022 | Jul 18, 2022 | Aug 29, 2022 |
| .NET 5 (container only) | `dotnet5.0` | AL2 | May 10, 2022 | N/A | N/A |
| .NET Core 2.1 | `dotnetcore2.1` | AL1 | Jan 5, 2022 | Jan 5, 2022 | Apr 13, 2022 |
| Node.js 10 | `nodejs10.x` | AL2 | Jul 30, 2021 | Jul 30, 2021 | Feb 14, 2022 |
| Ruby 2.5 | `ruby2.5` | AL1 | Jul 30, 2021 | Jul 30, 2021 | Mar 31, 2022 |
| Python 2.7 | `python2.7` | AL1 | Jul 15, 2021 | Jul 15, 2021 | May 30, 2022 |
| Node.js 8.10 | `nodejs8.10` | AL1 | Mar 6, 2020 | Feb 4, 2020 | Mar 6, 2020 |
| Node.js 4.3 | `nodejs4.3` | AL1 | Mar 5, 2020 | Feb 3, 2020 | Mar 5, 2020 |
| Node.js 4.3 edge | `nodejs4.3-edge` | AL1 | Mar 5, 2020 | Mar 31, 2019 | Apr 30, 2019 |
| Node.js 6.10 | `nodejs6.10` | AL1 | Aug 12, 2019 | Jul 12, 2019 | Aug 12, 2019 |
| .NET Core 1.0 | `dotnetcore1.0` | AL1 | Jun 27, 2019 | Jun 30, 2019 | Jul 30, 2019 |
| .NET Core 2.0 | `dotnetcore2.0` | AL1 | May 30, 2019 | Apr 30, 2019 | May 30, 2019 |
| Node.js 0.10 | `nodejs` | AL1 | Aug 30, 2016 | Sep 30, 2016 | Oct 31, 2016 |

"AL1" is the page's "Amazon Linux". Functions on deprecated runtimes keep
running indefinitely, so lambda-sca must accept deprecated identifiers as
input and should flag them.

### 6. Symlinks, case sensitivity, file-versus-directory collisions

Not stated on any fetched page (chapter-layers, packaging-layers,
adding-layers, python-layers, nodejs-layers, java-layers).

## B. Anchore

### 7. Go library versus binary, and API stability

- **Syft reaches v1.0** (summarised, published 2024-02-29)
  https://anchore.com/blog/syft-reaches-v1-0
  - Quote: "Version 1 primarily signals a stabilization of the CLI and API."
  - Breaking changes are tied to a major version bump of Syft.
  - The Syft JSON schema is versioned separately. The default JSON output is
    promised not to take breaking changes, and any older Syft JSON document
    can be converted to the latest.
  - The post says "API", not "Go API". A separate guarantee for the Go
    library is not stated. The term semantic versioning is not used.
- **architecture/syft** (summarised, modified 2026-11-20, copy 2026-12-17)
  https://oss.anchore.com/docs/architecture/syft/
  - Quote: CLI and library "are separate layers with a clear boundary".
  - The core library is the `syft` package: it takes a `source.Source` and
    produces an `sbom.SBOM`. Entry points shown are `GetSource` and
    `CreateSBOM`.
  - Public-versus-internal packages, stability promises, advice on library
    versus binary: not stated.
- **contributing/syft** (summarised, modified 2026-11-20, copy 2026-12-10)
  https://oss.anchore.com/docs/contributing/syft/
  - Points to pkg.go.dev for the public Go API.
  - API stability, breaking-change policy, unknowns: not stated.
- **architecture/grype** (summarised, modified 2026-11-20, copy 2026-12-17)
  https://oss.anchore.com/docs/architecture/grype/
  - Quote: "The `grype` package and subpackages implement Grype's core
    library."
  - Lists subpackages (`db`, `match`, `matcher`, `pkg`, `search`, `version`,
    `vulnerability`, `presenter`) with no usage instructions.
  - API stability, library-versus-CLI guidance, loading the database from
    library code: not stated.

Reading for the library-versus-subprocess ADR: Syft has a public v1 promise
that plausibly covers its Go API. Grype has no stated promise at all. Nothing
in the docs recommends one integration style over the other.

### 8. Grype database

- **architecture/grype-db** (summarised, modified 2026-11-20, copy 2026-12-17)
  https://oss.anchore.com/docs/architecture/grype-db/
  - Quote: builds are "upload[ed] to Cloudflare R2 (S3-compatible storage)".
    (The bracketed letters adapt the tense; the page says "upload them to".)
  - Distribution base URL: `https://grype.anchore.io/databases/...`
  - Schema v6 is current. Its pointer file is
    `databases/v{major}/latest.json`, written atomically with each build.
  - Schema v5 is legacy and used `databases/listing.json`.
  - Schemas v1 to v4 are unsupported and their code is removed.
  - The publisher workflow runs daily.
  - Retention, sizes, licence of contents: not stated.
- **guides/vulnerability/database** (summarised, modified 2026-11-20)
  https://oss.anchore.com/docs/guides/vulnerability/database/
  - Quote: scans fail "if the vulnerability database is more than 5 days old".
  - The threshold is `db.max-allowed-built-age`.
  - Download source, retention, size, offline use, archive import, licence:
    not stated.
  - Consequence for lambda-sca: a pinned database in tests needs this check
    raised or disabled, or tests fail five days after the pin.
- **announcements/grype-db-v5-eol** (summarised, published 2026-01-08,
  modified 2026-11-20)
  https://oss.anchore.com/docs/announcements/grype-db-v5-eol/
  - Quote: "You are affected if you are running Grype older than v0.88.0."
  - Schema v5 updates were set to stop on March 6, 2026.
  - Retention, URLs, sizes: not stated.
- **contributing/grype-db** (summarised, modified 2026-11-06, copy 2026-11-13)
  https://oss.anchore.com/docs/contributing/grype-db/
  - Retention, sizes, publish URLs, licence: not stated.
- **Grype DB schema v5 to v6 blog post** (summarised, published 2025-03-11)
  https://anchore.com/blog/grype-db-schema-evolution-from-v5-to-v6-smaller-faster-better/
  - Sizes at that time: v6 900 MB uncompressed and 65 MB compressed; v5
    1.6 GB and 210 MB.
  - These figures are 21 months old. Current size is not stated anywhere
    fetched.
  - Licence and retention: not stated.

### 9. Syft unknowns

- **reference/syft/configuration** (summarised, Syft 1.54.0, modified
  2026-11-20, copy 2026-12-15)
  https://oss.anchore.com/docs/reference/syft/configuration/
  - The tool summarised this section instead of reproducing it. Check the
    page for exact comments.

    | Key | Default | Environment variable |
    |---|---|---|
    | `unknowns.remove-when-packages-defined` | `true` | `SYFT_UNKNOWNS_REMOVE_WHEN_PACKAGES_DEFINED` |
    | `unknowns.executables-without-packages` | `true` | `SYFT_UNKNOWNS_EXECUTABLES_WITHOUT_PACKAGES` |
    | `unknowns.unexpanded-archives` | `true` | `SYFT_UNKNOWNS_UNEXPANDED_ARCHIVES` |

  - As summarised: the first drops unknown errors on files where packages
    were found; the second reports executables with no identified package;
    the third reports archives that were not expanded and searched.
- **guides/sbom/formats** (summarised, copy 2026-12-17; only the first
  100,000 of about 572,000 characters were read)
  https://oss.anchore.com/docs/guides/sbom/formats/
  - An `unknowns` field appears only in the `json` (syft-json) example.
  - Quote, an example entry: "unknowns-labeler: no package identified in
    executable file".
  - Whether SPDX, CycloneDX or other formats carry unknowns: not stated in
    the part read.
- **reference/syft/json/latest** (copy 2026-12-13)
  https://oss.anchore.com/docs/reference/syft/json/latest
  - Returned only front matter pointing to
    https://oss.anchore.com/docs/reference/syft/json/16/ . The `unknowns`
    field definition was not read.
- A prose definition of "unknowns" was not found on any fetched page.

Relevance: Syft's unknowns already cover two of lambda-sca's blind-spot
classes (opaque executables, unexpanded archives). Blind-spot detection
should build on them and add what they miss, mainly bundled JavaScript and
stripped Python metadata.

## Leads not verified

These came from search-result snippets, not fetched pages. Verify before use.

- An Italian-locale copy of the lambda-nodejs page says Lambda searches
  NODE_PATH when loading ES modules and that ES modules can load from layers.
  The current English page does not contain this.
- An AWS knowledge-center article says layered ES module dependencies are
  unsupported on Node.js 16 and earlier and supported from Node.js 18.
- pkg.go.dev shows `CreateSBOMConfig.WithUnknownsConfig`, added in Syft
  v1.14.0, with a `cataloging.UnknownsConfig` type.
- A third-party type definition gives an older NODE_PATH that matches the
  AWS sample value, including `$LAMBDA_RUNTIME_DIR/node_modules`.

## Could not find or reach

- Collision winner between layers.
- Order of the two Python `/opt` paths.
- Java ordering across function classes, `lib/*.jar` and `/opt/java/lib`.
- Symlink, case-sensitivity and file-versus-directory behaviour.
- ES module and NODE_PATH behaviour on the English AWS pages.
- Location of the bundled Node.js SDK.
- Canonical URLs for nodejs-package and adding-layers (the fetch tool
  refused them; regional-path copies were read).
- The Syft JSON schema page body.
- The remaining 470,000 characters of the Syft formats guide.
- Grype database retention, current size and licence. `latest.json` and the
  grype and grype-db repositories were not fetched; size and licence are most
  likely there.
- Any Grype library API stability statement.
- Live reads of any page.

## Suggested empirical tests

One throwaway function per runtime answers most of the open items. Each
prints the real search path and loads a marker module that exists in several
places.

1. Python: print `sys.path`; place the same module in the function ZIP,
   `/opt/python`, and `/opt/python/lib/python3.x/site-packages` across two
   layers; record which loads.
2. Node.js: print `process.env.NODE_PATH`; repeat the marker test with
   `require` and with `import`, across `nodejs/node_modules` and
   `nodejs/nodeXX/node_modules` in two layers; locate the bundled SDK with
   `require.resolve`.
3. Java: print `java.class.path`; place the same class in function classes,
   function `lib/a.jar`, function `lib/b.jar`, and a layer JAR.
4. Layer collisions: two layers with the same file path, attached in both
   orders; read the file from `/opt`.
5. Filesystem edge cases: a layer with a symlink, two names differing only
   by case, and a file in one layer where another has a directory.
