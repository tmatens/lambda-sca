#!/usr/bin/env bash
# Builds the evaluation corpus (first built for spike A, PLAN.md section 9):
# Lambda artifacts produced by real, pinned toolchains, each with its ground
# truth.
#
# Usage: build.sh <out-dir> [js|holdout|python|binaries|java|layered|all]
#
# Every case is written to <out-dir>/<case>/ as artifact.zip and meta.json:
#   {"name": ..., "kind": "clean|bundled-js|stripped-python|shaded-jar|opaque-binary",
#    "truth": [{"name","version","ecosystem"}], "note": ...}
# Layered cases add layerN.zip files, "layers", "runtime" and "expect": the
# resolution status each package copy must get.
# The java part needs Maven and the binaries part needs Rust; CI has both.
set -euo pipefail

OUT=$(realpath -m "${1:?usage: build.sh <out-dir> [part]}")
PART=${2:-all}
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE" # esbuild metafile paths are relative to the working directory
TOOLS=$HERE/tools/node_modules/.bin
WORK=$OUT/.work
mkdir -p "$OUT" "$WORK"

zipdir() { python3 -I "$HERE/tools/zipdir.py" "$1" "$2"; }

# meta <case> <kind> <truth-json-file|-> <note>
meta() {
  python3 -I - "$OUT/$1/meta.json" "$1" "$2" "$3" "$4" <<'PY'
import json, sys
out, name, kind, truth, note = sys.argv[1:6]
truth = [] if truth == "-" else json.load(open(truth))
json.dump({"name": name, "kind": kind, "truth": truth, "note": note}, open(out, "w"), indent=2)
PY
}

# finish <case> <staging-dir> <kind> <truth|-> <note>
finish() {
  mkdir -p "$OUT/$1"
  zipdir "$2" "$OUT/$1/artifact.zip"
  meta "$1" "$3" "$4" "$5"
  echo "built $1 ($3)"
}

# with_lock <case> <lockfile>: ship the lockfile the case was built from, so
# the evaluation can measure --lockfile.
with_lock() {
  cp "$2" "$OUT/$1/$(basename "$2")"
  python3 -I - "$OUT/$1/meta.json" "$(basename "$2")" <<'PY'
import json, sys
m = json.load(open(sys.argv[1])); m["lockfile"] = sys.argv[2]
json.dump(m, open(sys.argv[1], "w"), indent=2)
PY
}

npm_truth() { # list installed prod packages of an app dir as truth JSON
  (cd "$1" && npm ls --all --omit=dev --json 2>/dev/null) | python3 -I -c '
import json, sys
seen = {}
def walk(deps):
    for name, d in (deps or {}).items():
        if "version" in d:
            seen[(name, d["version"])] = {"name": name, "version": d["version"], "ecosystem": "npm"}
        walk(d.get("dependencies"))
walk(json.load(sys.stdin).get("dependencies"))
print(json.dumps(sorted(seen.values(), key=lambda p: (p["name"], p["version"])), indent=2))'
}

build_js() {
  local app=$HERE/app-node stage
  (cd "$app" && npm ci --no-audit --no-fund --silent)
  npm_truth "$app" >"$WORK/npm-truth.json"

  # Ground truth for bundles: what esbuild actually pulled in.
  "$TOOLS/esbuild" "$app/src/handler.js" --bundle --platform=node --format=cjs \
    --metafile="$WORK/meta.json" --outfile="$WORK/probe.js" --log-level=warning
  node "$HERE/tools/truth.mjs" "$WORK/meta.json" >"$WORK/bundle-truth.json"

  # --- clean: function with node_modules, no bundling.
  stage=$WORK/clean-node-function; rm -rf "$stage"; mkdir -p "$stage"
  cp -r "$app/src" "$app/package.json" "$app/package-lock.json" "$app/node_modules" "$stage/"
  rm -f "$stage/package-lock.json" # what most deploy tools ship
  finish clean-node-function "$stage" clean "$WORK/npm-truth.json" "npm install, no bundler"

  # --- clean: layer with nodejs/node_modules. Several packages ship their own
  # minified dist bundles (axios, lodash, dayjs): a detector must not flag them.
  stage=$WORK/clean-node-layer; rm -rf "$stage"; mkdir -p "$stage/nodejs"
  cp -r "$app/node_modules" "$app/package.json" "$stage/nodejs/"
  finish clean-node-layer "$stage" clean "$WORK/npm-truth.json" "layer, nodejs/node_modules"

  # --- clean: versioned layer path.
  stage=$WORK/clean-node-layer-versioned; rm -rf "$stage"; mkdir -p "$stage/nodejs/node22"
  cp -r "$app/node_modules" "$stage/nodejs/node22/"
  finish clean-node-layer-versioned "$stage" clean "$WORK/npm-truth.json" "layer, nodejs/node22/node_modules"

  # --- clean: handler only, no dependencies.
  stage=$WORK/clean-node-handler-only; rm -rf "$stage"; mkdir -p "$stage"
  cat >"$stage/index.mjs" <<'JS'
export const handler = async (event) => ({ statusCode: 200, body: JSON.stringify({ ok: true, n: Object.keys(event).length }) });
JS
  finish clean-node-handler-only "$stage" clean - "handler only"

  # --- clean: TypeScript compiled file by file (tsc), node_modules alongside.
  stage=$WORK/clean-node-tsc; rm -rf "$stage"; mkdir -p "$stage/src"
  cp "$app/src/"*.js "$stage/src/"
  for f in "$stage"/src/*.js; do mv "$f" "${f%.js}.ts"; done
  (cd "$stage" && "$TOOLS/tsc" --allowJs --checkJs false --outDir dist --module commonjs --target es2022 --skipLibCheck src/*.ts >/dev/null 2>&1 || true)
  rm -rf "$stage/src"; cp -r "$app/node_modules" "$stage/"
  finish clean-node-tsc "$stage" clean "$WORK/npm-truth.json" "tsc output, not bundled"

  # --- clean: a larger first-party code base, not bundled.
  stage=$WORK/clean-node-firstparty; rm -rf "$stage"; mkdir -p "$stage/lib"
  for i in $(seq 1 40); do
    printf 'const n%d = (x) => x * %d;\nmodule.exports = { n%d, name: "module-%d" };\n' "$i" "$i" "$i" "$i" >"$stage/lib/m$i.js"
  done
  # shellcheck disable=SC2016 # JavaScript template literal, not shell
  printf 'const lib = Array.from({length: 40}, (_, i) => require(`./lib/m${i+1}`));\nexports.handler = async () => lib.length;\n' >"$stage/index.js"
  finish clean-node-firstparty "$stage" clean - "40 first-party modules, not bundled"

  # --- clean: a large generated data module (not code) beside the handler.
  stage=$WORK/clean-node-data-module; rm -rf "$stage"; mkdir -p "$stage"
  python3 -I -c '
import json
rows = [{"id": i, "code": f"R{i:05d}", "name": f"Region {i}", "rate": i % 17 / 10} for i in range(6000)]
print("module.exports = [")
for r in rows:
    print("  " + json.dumps(r) + ",")
print("];")' >"$stage/regions.js"
  printf 'const regions = require("./regions");\nexports.handler = async () => regions.length;\n' >"$stage/index.js"
  finish clean-node-data-module "$stage" clean - "350 KB generated data module"

  # --- bundled: esbuild, many shapes.
  local -a shapes=(
    "esbuild-cjs:--format=cjs"
    "esbuild-cjs-min:--format=cjs --minify"
    "esbuild-cjs-min-map:--format=cjs --minify --sourcemap"
    "esbuild-cjs-min-inline-map:--format=cjs --minify --sourcemap=inline"
    "esbuild-esm:--format=esm"
    "esbuild-esm-min:--format=esm --minify"
    "esbuild-cdk-default:--format=cjs --target=node22 --external:@aws-sdk/*"
    "esbuild-sam-default:--format=cjs --target=es2020 --minify"
    "esbuild-min-legal-none:--format=cjs --minify --legal-comments=none"
  )
  for s in "${shapes[@]}"; do
    local name=${s%%:*} flags=${s#*:}
    stage=$WORK/$name; rm -rf "$stage"; mkdir -p "$stage"
    # shellcheck disable=SC2086 # flags are deliberately split
    "$TOOLS/esbuild" "$app/src/handler.js" --bundle --platform=node $flags \
      --outfile="$stage/index.js" --log-level=warning
    finish "bundled-$name" "$stage" bundled-js "$WORK/bundle-truth.json" "esbuild $flags"
    with_lock "bundled-$name" "$app/package-lock.json"
  done

  # --- bundled: webpack production and development.
  for mode in production development; do
    stage=$WORK/webpack-$mode; rm -rf "$stage"; mkdir -p "$stage"
    (cd "$HERE/tools" && APP=$app OUTDIR=$stage MODE=$mode "$TOOLS/webpack" --config webpack.config.cjs >/dev/null)
    finish "bundled-webpack-$mode" "$stage" bundled-js "$WORK/bundle-truth.json" "webpack mode=$mode"
    with_lock "bundled-webpack-$mode" "$app/package-lock.json"
  done

  # --- bundled: rollup, plain and minified.
  for min in "" 1; do
    local name=rollup${min:+-min}
    stage=$WORK/$name; rm -rf "$stage"; mkdir -p "$stage"
    (cd "$HERE/tools" && APP=$app OUTDIR=$stage MINIFY=$min "$TOOLS/rollup" -c rollup.config.mjs --silent)
    finish "bundled-$name" "$stage" bundled-js "$WORK/bundle-truth.json" "rollup${min:+ + terser}"
    with_lock "bundled-$name" "$app/package-lock.json"
  done

  # --- bundled: pnpm layout, so bundle paths carry versions.
  local papp=$WORK/pnpm-app; rm -rf "$papp"; mkdir -p "$papp"
  cp -r "$app/src" "$app/package.json" "$papp/"
  (cd "$papp" && "$TOOLS/pnpm" install --silent --config.node-linker=isolated --ignore-scripts >/dev/null)
  "$TOOLS/esbuild" "$papp/src/handler.js" --bundle --platform=node --format=cjs \
    --metafile="$WORK/pmeta.json" --outfile="$WORK/pprobe.js" --log-level=warning
  node "$HERE/tools/truth.mjs" "$WORK/pmeta.json" >"$WORK/pnpm-truth.json"
  for min in "" "--minify"; do
    local name=esbuild-pnpm${min:+-min}
    stage=$WORK/$name; rm -rf "$stage"; mkdir -p "$stage"
    # shellcheck disable=SC2086
    "$TOOLS/esbuild" "$papp/src/handler.js" --bundle --platform=node --format=cjs $min \
      --outfile="$stage/index.js" --log-level=warning
    finish "bundled-$name" "$stage" bundled-js "$WORK/pnpm-truth.json" "pnpm layout, esbuild $min"
    with_lock "bundled-$name" "$papp/pnpm-lock.yaml"
  done

  # --- bundled: ESM-only dependencies (no CommonJS wrapper survives).
  local eapp=$HERE/app-node-esm
  (cd "$eapp" && npm ci --no-audit --no-fund --silent)
  "$TOOLS/esbuild" "$eapp/src/handler.mjs" --bundle --platform=node --format=esm \
    --metafile="$WORK/emeta.json" --outfile="$WORK/eprobe.js" --log-level=warning
  node "$HERE/tools/truth.mjs" "$WORK/emeta.json" >"$WORK/esm-truth.json"
  for s in "esbuild-esmonly-min:--format=esm --minify --legal-comments=none" "esbuild-esmonly:--format=esm"; do
    local name=${s%%:*} flags=${s#*:}
    stage=$WORK/$name; rm -rf "$stage"; mkdir -p "$stage"
    # shellcheck disable=SC2086
    "$TOOLS/esbuild" "$eapp/src/handler.mjs" --bundle --platform=node $flags \
      --outfile="$stage/index.mjs" --log-level=warning
    finish "bundled-$name" "$stage" bundled-js "$WORK/esm-truth.json" "ESM-only deps, esbuild $flags"
    with_lock "bundled-$name" "$eapp/package-lock.json"
  done
  for min in "" 1; do
    local name=rollup-esmonly${min:+-min}
    stage=$WORK/$name; rm -rf "$stage"; mkdir -p "$stage"
    (cd "$HERE/tools" && APP=$eapp ENTRY=src/handler.mjs FORMAT=es OUTDIR=$stage MINIFY=$min "$TOOLS/rollup" -c rollup.config.mjs --silent)
    finish "bundled-$name" "$stage" bundled-js "$WORK/esm-truth.json" "ESM-only deps, rollup${min:+ + terser}"
    with_lock "bundled-$name" "$eapp/package-lock.json"
  done

  # --- bundled: partial bundle, some packages left external in node_modules.
  stage=$WORK/esbuild-partial; rm -rf "$stage"; mkdir -p "$stage/node_modules"
  "$TOOLS/esbuild" "$app/src/handler.js" --bundle --platform=node --format=cjs --minify \
    --external:axios --outfile="$stage/index.js" --log-level=warning
  cp -r "$app/node_modules/axios" "$stage/node_modules/"
  finish bundled-esbuild-partial "$stage" bundled-js "$WORK/bundle-truth.json" "esbuild, axios external"
  with_lock bundled-esbuild-partial "$app/package-lock.json"
}

# Held-out set: built and measured without looking at the output first, to
# check the detector was not tuned to the cases above.
build_holdout() {
  local app=$HERE/app-node-holdout stage
  (cd "$app" && npm ci --no-audit --no-fund --silent)
  "$TOOLS/esbuild" "$app/src/handler.js" --bundle --platform=node --format=cjs \
    --metafile="$WORK/hmeta.json" --outfile="$WORK/hprobe.js" --log-level=warning
  node "$HERE/tools/truth.mjs" "$WORK/hmeta.json" >"$WORK/holdout-truth.json"
  npm_truth "$app" >"$WORK/holdout-npm-truth.json"

  for min in "" "-m"; do
    local name=holdout-ncc${min:+-min}
    stage=$WORK/$name; rm -rf "$stage" "$WORK/ncc-out"
    # shellcheck disable=SC2086
    "$TOOLS/ncc" build "$app/src/handler.js" -o "$WORK/ncc-out" -q $min
    mkdir -p "$stage"; cp -r "$WORK/ncc-out/." "$stage/"
    finish "$name" "$stage" bundled-js "$WORK/holdout-truth.json" "ncc build $min"
    with_lock "$name" "$app/package-lock.json"
  done
  for s in "holdout-tsup-cjs:--format cjs" "holdout-tsup-esm-min:--format esm --minify"; do
    local name=${s%%:*} flags=${s#*:}
    stage=$WORK/$name; rm -rf "$stage" "$WORK/tsup-out"
    # shellcheck disable=SC2086
    (cd "$app" && ENTRY=src/handler.js OUTDIR=$WORK/tsup-out "$TOOLS/tsup" --config "$HERE/tools/tsup.config.mjs" $flags)
    mkdir -p "$stage"; cp -r "$WORK/tsup-out/." "$stage/"
    finish "$name" "$stage" bundled-js "$WORK/holdout-truth.json" "tsup $flags"
    with_lock "$name" "$app/package-lock.json"
  done

  stage=$WORK/holdout-clean-function; rm -rf "$stage"; mkdir -p "$stage"
  cp -r "$app/src" "$app/package.json" "$app/node_modules" "$stage/"
  finish holdout-clean-function "$stage" clean "$WORK/holdout-npm-truth.json" "npm install, no bundler"

  # A large hand-written first-party file. The size rule is expected to
  # flag this; it is here to measure that cost, not to pass.
  stage=$WORK/holdout-clean-large-firstparty; rm -rf "$stage"; mkdir -p "$stage"
  python3 -I -c '
for i in range(2500):
    print(f"function rule{i}(order) {{\n  if (order.total > {i}) {{ return {{ id: order.id, rule: \"r{i}\", ok: true }}; }}\n  return null;\n}}")
print("exports.handler = async (o) => [" + ",".join(f"rule{i}" for i in range(2500)) + "].map((f) => f(o)).filter(Boolean).length;")' >"$stage/index.js"
  finish holdout-clean-large-firstparty "$stage" clean - "about 250 KB of first-party code in one file"

  stage=$WORK/holdout-clean-tsc-multi; rm -rf "$stage"; mkdir -p "$stage/src/services" "$stage/src/models"
  for i in $(seq 1 12); do
    printf 'export class Service%d {\n  run(x: number): number { return x + %d; }\n}\n' "$i" "$i" >"$stage/src/services/s$i.ts"
    printf 'export interface Model%d { id: string; n: number }\n' "$i" >"$stage/src/models/m$i.ts"
  done
  printf 'import { Service1 } from "./services/s1";\nexport const handler = async () => new Service1().run(1);\n' >"$stage/src/index.ts"
  (cd "$stage" && "$TOOLS/tsc" --outDir dist --module commonjs --target es2022 src/*.ts src/*/*.ts >/dev/null)
  rm -rf "$stage/src"
  finish holdout-clean-tsc-multi "$stage" clean - "tsc, 25 files"
}

build_python() {
  local req=$HERE/app-python/requirements.txt site stage
  site=$WORK/py-site; rm -rf "$site"
  uv pip install --quiet --require-hashes --no-deps --target "$site" \
    --python-platform x86_64-manylinux2014 --python-version 3.12 --only-binary :all: -r "$req"
  python3 -I - "$site" >"$WORK/py-truth.json" <<'PY'
import json, os, re, sys
site = sys.argv[1]
out = []
for d in sorted(os.listdir(site)):
    if d.endswith(".dist-info"):
        meta = open(os.path.join(site, d, "METADATA"), encoding="utf-8").read()
        name = re.search(r"^Name: (.+)$", meta, re.M).group(1).strip()
        ver = re.search(r"^Version: (.+)$", meta, re.M).group(1).strip()
        out.append({"name": name, "version": ver, "ecosystem": "pypi"})
print(json.dumps(out, indent=2))
PY

  # --- clean: dependencies in the function root, with metadata.
  stage=$WORK/clean-python-function; rm -rf "$stage"; mkdir -p "$stage"
  cp -r "$site/." "$stage/"; cp -r "$HERE/app-python/app" "$stage/"
  cp "$HERE/app-python/lambda_function.py" "$stage/"
  finish clean-python-function "$stage" clean "$WORK/py-truth.json" "pip --target into the function root"

  # --- clean: layer, both documented paths.
  stage=$WORK/clean-python-layer; rm -rf "$stage"; mkdir -p "$stage/python"
  cp -r "$site/." "$stage/python/"
  finish clean-python-layer "$stage" clean "$WORK/py-truth.json" "layer, python/"
  stage=$WORK/clean-python-layer-site; rm -rf "$stage"; mkdir -p "$stage/python/lib/python3.12/site-packages"
  cp -r "$site/." "$stage/python/lib/python3.12/site-packages/"
  finish clean-python-layer-site "$stage" clean "$WORK/py-truth.json" "layer, python/lib/python3.12/site-packages"

  # --- clean: handler only.
  stage=$WORK/clean-python-handler-only; rm -rf "$stage"; mkdir -p "$stage"
  cp "$HERE/app-python/lambda_function.py" "$stage/"
  finish clean-python-handler-only "$stage" clean - "handler only"

  # --- clean: first-party package carrying __version__ and a LICENSE, the
  # signals a stripped third-party package also has.
  stage=$WORK/clean-python-firstparty; rm -rf "$stage"; mkdir -p "$stage"
  cp -r "$site/." "$stage/"; cp -r "$HERE/app-python/app" "$stage/"
  cp "$HERE/app-python/lambda_function.py" "$stage/"
  printf '__version__ = "2.3.1"\n' >>"$stage/app/__init__.py"
  printf 'Proprietary. Internal use only.\n' >"$stage/LICENSE"
  finish clean-python-firstparty "$stage" clean "$WORK/py-truth.json" "first-party package with __version__"

  # --- clean: a layer of the organisation's own shared code, no metadata.
  stage=$WORK/clean-python-layer-shared; rm -rf "$stage"; mkdir -p "$stage/python/acme_common/aws"
  printf '"""Shared helpers."""\n__version__ = "1.4.0"\n' >"$stage/python/acme_common/__init__.py"
  for m in logging config retry; do printf 'def %s():\n    return "%s"\n' "$m" "$m" >"$stage/python/acme_common/$m.py"; done
  printf '' >"$stage/python/acme_common/aws/__init__.py"
  printf 'def client(name):\n    return name\n' >"$stage/python/acme_common/aws/clients.py"
  finish clean-python-layer-shared "$stage" clean - "first-party shared code in a layer"

  # --- stripped: dist-info removed.
  stage=$WORK/stripped-python; rm -rf "$stage"; mkdir -p "$stage"
  cp -r "$site/." "$stage/"; cp "$HERE/app-python/lambda_function.py" "$stage/"
  rm -rf "$stage"/*.dist-info
  finish stripped-python-no-dist-info "$stage" stripped-python "$WORK/py-truth.json" "dist-info removed"

  # --- stripped: serverless-python-requirements style slim (dist-info,
  # __pycache__ and tests removed).
  stage=$WORK/stripped-python-slim; rm -rf "$stage"; mkdir -p "$stage"
  cp -r "$site/." "$stage/"; cp "$HERE/app-python/lambda_function.py" "$stage/"
  find "$stage" -depth \( -name '*.dist-info' -o -name '__pycache__' -o -name tests -o -name '*.pyc' \) -exec rm -rf {} +
  finish stripped-python-slim "$stage" stripped-python "$WORK/py-truth.json" "slim-style strip"

  # --- stripped: layer with stripped packages.
  stage=$WORK/stripped-python-layer; rm -rf "$stage"; mkdir -p "$stage/python"
  cp -r "$site/." "$stage/python/"; rm -rf "$stage"/python/*.dist-info
  finish stripped-python-layer "$stage" stripped-python "$WORK/py-truth.json" "layer, dist-info removed"

  # --- stripped: vendored tree inside the function.
  stage=$WORK/stripped-python-vendored; rm -rf "$stage"; mkdir -p "$stage/vendor"
  cp -r "$site/." "$stage/vendor/"; rm -rf "$stage"/vendor/*.dist-info
  cp "$HERE/app-python/lambda_function.py" "$stage/"
  finish stripped-python-vendored "$stage" stripped-python "$WORK/py-truth.json" "vendor/ without metadata"

  # --- stripped: small pure-Python packages only (no extension modules,
  # no py.typed), the hardest case for structural signals.
  local pure=$WORK/py-pure; rm -rf "$pure"
  uv pip install --quiet --require-hashes --no-deps --target "$pure" \
    --python-platform x86_64-manylinux2014 --python-version 3.12 --only-binary :all: -r "$HERE/app-python/requirements-pure.txt"
  python3 -I - "$pure" >"$WORK/py-pure-truth.json" <<'PY'
import json, os, re, sys
site = sys.argv[1]
out = []
for d in sorted(os.listdir(site)):
    if d.endswith(".dist-info"):
        meta = open(os.path.join(site, d, "METADATA"), encoding="utf-8").read()
        out.append({"name": re.search(r"^Name: (.+)$", meta, re.M).group(1).strip(),
                    "version": re.search(r"^Version: (.+)$", meta, re.M).group(1).strip(), "ecosystem": "pypi"})
print(json.dumps(out, indent=2))
PY
  stage=$WORK/stripped-python-pure; rm -rf "$stage"; mkdir -p "$stage"
  cp -r "$pure/." "$stage/"; cp "$HERE/app-python/lambda_function.py" "$stage/"
  rm -rf "$stage"/*.dist-info
  finish stripped-python-pure "$stage" stripped-python "$WORK/py-pure-truth.json" "pure-Python packages, dist-info removed"

  # --- stripped: only one package stripped, the rest intact.
  stage=$WORK/stripped-python-partial; rm -rf "$stage"; mkdir -p "$stage"
  cp -r "$site/." "$stage/"; cp "$HERE/app-python/lambda_function.py" "$stage/"
  rm -rf "$stage"/PyYAML-*.dist-info "$stage"/pyyaml-*.dist-info
  # Truth is every installed package: the intact ones are really present.
  finish stripped-python-partial "$stage" stripped-python "$WORK/py-truth.json" "PyYAML metadata removed only"
}

build_binaries() {
  local stage
  # --- Go binary: carries build info, so it is not a blind spot for Syft.
  stage=$WORK/bin-go; rm -rf "$stage"; mkdir -p "$stage" "$WORK/gobin"
  cat >"$WORK/gobin/main.go" <<'GO'
package main

import "fmt"

func main() { fmt.Println("bootstrap") }
GO
  printf 'module example.com/bootstrap\n\ngo 1.24\n' >"$WORK/gobin/go.mod"
  (cd "$WORK/gobin" && CGO_ENABLED=0 go build -trimpath -o "$stage/bootstrap" .)
  # The binary contains the Go standard library it was built with.
  printf '[{"name":"stdlib","version":"%s","ecosystem":"golang"}]' "$(go env GOVERSION | sed 's/^go//')" >"$WORK/go-truth.json"
  finish clean-go-bootstrap "$stage" clean "$WORK/go-truth.json" "Go binary with build info"

  # --- PyInstaller one-file binary. Needs objdump (binutils); CI has it.
  if command -v objdump >/dev/null; then
    stage=$WORK/bin-pyinstaller; rm -rf "$stage" "$WORK/pyi"; mkdir -p "$stage" "$WORK/pyi"
    uv venv --quiet "$WORK/pyi/venv"
    uv pip install --quiet --python "$WORK/pyi/venv/bin/python" --require-hashes -r "$HERE/app-python/pyinstaller-requirements.txt"
    cp "$HERE/app-python/lambda_function.py" "$WORK/pyi/"
    (cd "$WORK/pyi" && venv/bin/pyinstaller --onefile --log-level ERROR --name bootstrap lambda_function.py >/dev/null)
    cp "$WORK/pyi/dist/bootstrap" "$stage/"
    finish opaque-pyinstaller "$stage" opaque-binary - "PyInstaller --onefile"

  else
    echo "skip opaque-pyinstaller: objdump not installed"
  fi

  # --- Node single executable application.
  stage=$WORK/bin-node-sea; rm -rf "$stage" "$WORK/sea"; mkdir -p "$stage" "$WORK/sea"
  "$TOOLS/esbuild" "$HERE/app-node/src/handler.js" --bundle --platform=node --format=cjs \
    --outfile="$WORK/sea/app.js" --log-level=warning
  printf '{"main":"app.js","output":"sea.blob","disableExperimentalSEAWarning":true}' >"$WORK/sea/sea.json"
  (cd "$WORK/sea" && node --experimental-sea-config sea.json >/dev/null)
  cp "$(command -v node)" "$WORK/sea/bootstrap"; chmod u+w "$WORK/sea/bootstrap"
  "$TOOLS/postject" "$WORK/sea/bootstrap" NODE_SEA_BLOB "$WORK/sea/sea.blob" \
    --sentinel-fuse NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2 >/dev/null
  cp "$WORK/sea/bootstrap" "$stage/"
  finish opaque-node-sea "$stage" opaque-binary "$WORK/bundle-truth.json" "Node SEA with the corpus app bundled"

  # --- Rust binary without cargo-auditable data. CI only.
  if command -v cargo >/dev/null; then
    stage=$WORK/bin-rust; rm -rf "$stage" "$WORK/rs"; mkdir -p "$stage"
    cp -r "$HERE/rust-app" "$WORK/rs"
    (cd "$WORK/rs" && cargo build --quiet --release)
    cp "$WORK/rs/target/release/bootstrap" "$stage/"
    printf '[{"name":"serde_json","version":"1.0.108","ecosystem":"cargo"}]' >"$WORK/rust-truth.json"
    finish opaque-rust "$stage" opaque-binary "$WORK/rust-truth.json" "Rust release build, stripped, no cargo-auditable"
  else
    echo "skip opaque-rust: cargo not installed"
  fi
}

build_java() {
  if ! command -v mvn >/dev/null; then
    echo "skip java: mvn not installed"; return
  fi
  local j=$HERE/java-app stage
  (cd "$j" && mvn -q -B package -DskipTests)
  (cd "$j" && mvn -q -B dependency:list -DincludeScope=runtime -DoutputFile="$WORK/deps.txt" -DexcludeTransitive=false)
  python3 -I - "$WORK/deps.txt" >"$WORK/java-truth.json" <<'PY'
import json, re, sys
out = []
for line in open(sys.argv[1]):
    m = re.match(r"\s+([\w.\-]+):([\w.\-]+):jar:([\w.\-]+):(compile|runtime)", line)
    if m:
        out.append({"name": f"{m.group(1)}:{m.group(2)}", "version": m.group(3), "ecosystem": "maven"})
print(json.dumps(sorted(out, key=lambda p: p["name"]), indent=2))
PY
  # --- clean: thin jar plus lib/*.jar, the documented Gradle-style layout.
  stage=$WORK/clean-java-lib; rm -rf "$stage"; mkdir -p "$stage/lib"
  (cd "$j" && mvn -q -B dependency:copy-dependencies -DincludeScope=runtime -DoutputDirectory="$stage/lib")
  (cd "$stage" && python3 -I -c 'import sys, zipfile; z = zipfile.ZipFile(sys.argv[1]); z.extractall(members=[n for n in z.namelist() if not n.startswith("META-INF/")])' "$j/target/lsca-corpus-java-1.0.0.jar")
  finish clean-java-lib "$stage" clean "$WORK/java-truth.json" "classes plus lib/*.jar"

  # --- clean: layer java/lib.
  stage=$WORK/clean-java-layer; rm -rf "$stage"; mkdir -p "$stage/java/lib"
  (cd "$j" && mvn -q -B dependency:copy-dependencies -DincludeScope=runtime -DoutputDirectory="$stage/java/lib")
  finish clean-java-layer "$stage" clean "$WORK/java-truth.json" "layer, java/lib"

  # --- shaded jars: each profile is a different shade configuration.
  # shade-default keeps every dependency's pom.properties, so a cataloger
  # sees all of them: it is not a blind spot, and is labelled clean.
  local kind
  for profile in shade-default shade-relocate shade-strip-meta; do
    stage=$WORK/$profile; rm -rf "$stage"; mkdir -p "$stage"
    (cd "$j" && mvn -q -B clean package -DskipTests -P "$profile")
    cp "$j/target/lsca-corpus-java-1.0.0.jar" "$stage/function.jar"
    kind=shaded-jar; [ "$profile" = shade-default ] && kind=clean
    finish "shaded-java-$profile" "$stage" "$kind" "$WORK/java-truth.json" "maven-shade profile $profile"
  done
}

# layered builds a function and layers with the same package in several
# places, so resolution is measured on real artifacts.
build_layered() {
  local d stage
  pyinstall() { # <requirements> <target>
    uv pip install --quiet --require-hashes --no-deps --target "$2" \
      --python-platform x86_64-manylinux2014 --python-version 3.12 --only-binary :all: -r "$1"
  }
  # layered <case> <runtime> <expect-json> <note>; function in $WORK/<case>/fn,
  # layers in $WORK/<case>/layer1, layer2, ...
  layered() {
    local c=$1 out=$OUT/$1 n=0 layers=()
    mkdir -p "$out"
    zipdir "$WORK/$c/fn" "$out/artifact.zip"
    for l in "$WORK/$c"/layer*; do
      n=$((n + 1)); zipdir "$l" "$out/layer$n.zip"; layers+=("\"layer$n.zip\"")
    done
    python3 -I - "$out/meta.json" "$c" "$2" "$3" "$4" "[$(IFS=,; echo "${layers[*]}")]" <<'PY'
import json, sys
out, name, runtime, expect, note, layers = sys.argv[1:7]
json.dump({"name": name, "kind": "layered", "runtime": runtime, "layers": json.loads(layers),
           "expect": json.loads(expect), "truth": [], "note": note}, open(out, "w"), indent=2)
PY
    echo "built $c (layered)"
  }

  d=$WORK/layered-python-function-wins; rm -rf "$d"; mkdir -p "$d/fn" "$d/layer1/python"
  pyinstall "$HERE/app-python/urllib3-old.txt" "$d/fn"
  pyinstall "$HERE/app-python/urllib3-new.txt" "$d/layer1/python"
  layered layered-python-function-wins python3.12 \
    '[{"name":"urllib3","version":"1.26.18","status":"loaded"},{"name":"urllib3","version":"2.2.2","status":"shadowed"}]' \
    "vulnerable copy in the function wins over a fixed one in a layer"

  d=$WORK/layered-python-vulnerable-shadowed; rm -rf "$d"; mkdir -p "$d/fn" "$d/layer1/python/lib/python3.12/site-packages"
  pyinstall "$HERE/app-python/urllib3-new.txt" "$d/fn"
  pyinstall "$HERE/app-python/urllib3-old.txt" "$d/layer1/python/lib/python3.12/site-packages"
  layered layered-python-vulnerable-shadowed python3.12 \
    '[{"name":"urllib3","version":"2.2.2","status":"loaded"},{"name":"urllib3","version":"1.26.18","status":"shadowed"}]' \
    "vulnerable copy in a layer is shadowed by a fixed one in the function"

  d=$WORK/layered-python-two-layers; rm -rf "$d"; mkdir -p "$d/fn" "$d/layer1/python" "$d/layer2/python"
  cp "$HERE/app-python/lambda_function.py" "$d/fn/"
  pyinstall "$HERE/app-python/urllib3-old.txt" "$d/layer1/python"
  pyinstall "$HERE/app-python/urllib3-new.txt" "$d/layer2/python"
  layered layered-python-two-layers python3.12 \
    '[{"name":"urllib3","version":"1.26.18","status":"ambiguous"},{"name":"urllib3","version":"2.2.2","status":"ambiguous"}]' \
    "two layers install the same package into python/: merge collision"

  d=$WORK/layered-node; rm -rf "$d"; mkdir -p "$d/fn" "$d/layer1/nodejs"
  (cd "$d/fn" && npm install --no-audit --no-fund --silent --no-package-lock semver@7.5.4 >/dev/null)
  (cd "$d/layer1/nodejs" && npm install --no-audit --no-fund --silent --no-package-lock semver@7.5.1 >/dev/null)
  printf 'exports.handler = async () => require("semver").valid("1.0.0");\n' >"$d/fn/index.js"
  layered layered-node nodejs22.x \
    '[{"name":"semver","version":"7.5.4","status":"loaded"},{"name":"semver","version":"7.5.1","status":"ambiguous"}]' \
    "vulnerable semver in a layer, fixed one in the function; the layer also holds semver's dependencies, so another layer package may require() the layer's copy (ADR-0008, Node.js amendment)"

  if command -v mvn >/dev/null; then
    d=$WORK/layered-java; rm -rf "$d"; mkdir -p "$d/fn/lib" "$d/layer1/java/lib"
    mvn -q -B dependency:copy -Dartifact=com.google.guava:guava:31.1-jre -DoutputDirectory="$d/fn/lib"
    mvn -q -B dependency:copy -Dartifact=com.google.guava:guava:32.1.3-jre -DoutputDirectory="$d/layer1/java/lib"
    layered layered-java java21 \
      '[{"name":"guava","version":"31.1-jre","status":"ambiguous"},{"name":"guava","version":"32.1.3-jre","status":"ambiguous"}]' \
      "guava in the function and in a layer: order not documented"
  else
    echo "skip layered-java: mvn not installed"
  fi
}

case $PART in
  js) build_js ;;
  holdout) build_holdout ;;
  python) build_python ;;
  binaries) build_binaries ;;
  java) build_java ;;
  layered) build_layered ;;
  all) build_js; build_holdout; build_python; build_binaries; build_java; build_layered ;;
  *) echo "unknown part $PART" >&2; exit 2 ;;
esac
