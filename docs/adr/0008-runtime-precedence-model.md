# 0008. Runtime precedence model

- Status: accepted
- Date: 2026-12-18

## Context

Layer-aware resolution needs to know, for each runtime, where packages are
searched for and which copy wins when the function and its layers carry the
same package. AWS documents part of this. The rest is unstated: which layer
wins a same-path collision, the order of the two Python layer directories,
the current `NODE_PATH`, and any ordering for Java between the function and its
layers (PLAN.md section 5; evidence in `docs/research/`).

A wrong "loaded" label is the worst error this tool can make: it tells a user
that a vulnerable copy is not the one in use.

## Decision

- The model is data, in `internal/runtime/model.json`, embedded in the binary.
  Each search root and each ordering rule names a citation, and the loader
  rejects the model if any rule's citation is missing or its confidence is not
  `documented` or `observed`.
- Citations record the URL read, the date of the page copy, what it says, and
  whether that is a verbatim quote or a summary.
- Where no rule decides, `Order` returns `Ambiguous` with the reason. It never
  falls back to a plausible guess.
- Only Python, Node.js and Java are modelled. Every other runtime identifier is
  accepted and reported as not modelled.
- Runtime identifiers come from AWS's supported and deprecated tables.
  Deprecated identifiers are accepted, because functions on them keep running,
  and flagged.

Rules in MVP1:

| Runtime | Decided | Source |
|---|---|---|
| Python | function before `/opt/python` and before `/opt/python/lib/pythonX.Y/site-packages` | python-package |
| Node.js | function `node_modules` before `/opt/nodejs/nodeNN/node_modules` and `/opt/nodejs/node_modules` | nodejs-package |
| Java | jars in the function's `lib` load in Unicode order; first class wins | java-package |

Ambiguous until the precedence experiment (spike B) settles them:

- which layer's file survives a same-path collision;
- `/opt/python` against `/opt/python/lib/pythonX.Y/site-packages`;
- `/opt/nodejs/nodeNN/node_modules` against `/opt/nodejs/node_modules` (the
  only documented `NODE_PATH` sample still names `node12`);
- for Java, function classes against function jars, function jars against
  layer jars, and the order of jars in `/opt/java/lib`.

Experiment results are added as rules with confidence `observed`, citing a
write-up committed under `docs/research/`.

A copy outside every modelled search root, such as a package vendored
under `setuptools/_vendor` or one in the site-packages directory of another
Python version, is `ambiguous` whether or not another copy sits on a search
path. Nothing documented shows it is not loaded (vendoring packages add
their own directory to the search path), so it is never labelled `shadowed`
by an unrelated copy; the copies on search paths are ordered among
themselves (added 2026-12-18).

Native libraries (RPM, deb, apk and binary packages) are found by the
dynamic loader through `LD_LIBRARY_PATH`, which lists the runtime image's own
directories before `/var/task/lib` and `/opt/lib`. The image's contents are
not modelled, so such a copy is `ambiguous`, and its reason says so rather
than calling it outside every search path (added 2026-12-18).

## Consequences

- Java resolution is mostly ambiguous until the experiment runs, and the user
  documentation must say so.
- Node.js 24 and 26 versioned layer directories are assumed to follow the
  documented `nodeNN` pattern; the published table stops at `node22`.
- Adding a runtime family, or a rule, is a data change with a citation, plus a
  fixture that exercises it.

## Amendment, 2026-12-18: external extensions

Every modelled family has a layer root `extensions` of kind `extension`
(citation `lambda-extensions`, docs/research/2026-12-18-lambda-extensions.md):
Lambda starts each file in `/opt/extensions` as an external extension, in its
own process. A package copy in such a file is `loaded` and is left out of
precedence groups, since it neither shadows nor is shadowed by other copies.
Before this, the 287 Go modules in the OpenTelemetry collector extension
layer were all `ambiguous`, "outside every documented search path". A binary
an extension script launches from elsewhere in `/opt` stays `ambiguous`.
## Amendment, 2026-12-18: Node.js copies in layers

AWS documents that the deployment package's dependencies take precedence
over the layers' (`nodejs-package`). That holds for `require()` calls in the
function's own code. Node resolves `require()` from the requiring file's
directory, through the `node_modules` of every ancestor, before `NODE_PATH`,
and the layers merge into one `/opt`. So a package in any layer that
requires a dependency loads the layer's copy, whatever the function holds.
A layer copy is therefore `shadowed` by the function's copy only when the
layers hold no package with another name that could require it; otherwise it
is `ambiguous`. Without this, a layer's own critical-severity dependency was
labelled `shadowed` and did not gate. Python and Java have one search path
for all code and are unaffected. Loose JavaScript in a layer outside any
package is not counted.
## Amendment, 2026-12-18: packages inside tar archives

No runtime imports from a tar archive. Node's `require()` cannot read an npm
package tarball, and Python's zipimport and Java's class loader read zip
archives only. A package found inside a `.tgz`, `.tar.gz` or other tar
archive is therefore on no search path, wherever the archive sits. It is
`ambiguous` on its own terms, as other off-path copies are, because the
function may unpack it at run time, and it no longer stops an installed copy
from being `loaded`. Zip-based archives (jars, wheels, eggs) are placed by
where the archive sits, as before.

## Amendment, 2026-12-19: Ruby

Ruby is modelled, with two roots and no ordering rule
(docs/research/2026-12-19-ruby-gem-paths.md):

- `function`: `vendor/bundle/ruby/X.Y.0`, where Bundler installs gems
  (`ruby-package`), and the first `GEM_PATH` entry in the documented sample
  value (`lambda-envvars-gem-path`);
- `layer-gems`: `ruby/gems/X.Y.0` in each layer (`ruby-layers`).

`X.Y.0` is the runtime's Ruby API version, the name RubyGems gives a gem
directory. A gem is placed by the gemspec RubyGems writes into the root's
`specifications/` directory when it installs the gem. A gem source tree, a
`Gemfile.lock` entry, or a gem directory built for another Ruby version is
on no search path and is `ambiguous`. That last case is common: the
OpenTelemetry Ruby layer carries trees for 3.3, 3.4 and 4.0.
`ruby/lib`, which is on `RUBYLIB`, holds plain Ruby files, not installed
gems, so no package is placed there.

There is no ordering rule, so a gem with more than one copy on a search
path is `ambiguous`, as Java's layer copies are. `GEM_PATH` order is
documented only as a sample value, and it would decide only between copies
of one version and platform. RubyGems activates the newest installed version
that satisfies the requirement, from whichever `GEM_PATH` directory holds
it, unless Bundler or an explicit `gem` call pins one. A rule that the
function's copy wins would label a layer's newer copy `shadowed` while it
is the one loaded.

Merge collisions now need copies in two different layers. Two copies one
layer holds side by side, such as a gem built for x86_64 and for aarch64,
are not a collision. They are `ambiguous` because no rule orders them.
