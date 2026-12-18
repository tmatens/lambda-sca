#!/usr/bin/env bash
# Runs lambda-sca, plain Grype and the Grype oracle over every corpus case.
# Usage: run.sh <corpus-dir> <results-dir> <lambda-sca-binary> <grype-binary> <db-dir>
set -euo pipefail
CORPUS=$1 RESULTS=$2 LSCA=$3 GRYPE=$4 DB=$5
HERE=$(cd "$(dirname "$0")" && pwd)
export GRYPE_DB_CACHE_DIR=$DB

runtime_for() {
  case $1 in
    *java*) echo java21 ;;
    *python*|*pyinstaller*) echo python3.12 ;;
    *rust*|*go-bootstrap*) echo provided.al2023 ;;
    *) echo nodejs22.x ;;
  esac
}

for meta in "$CORPUS"/*/meta.json; do
  dir=$(dirname "$meta"); case=$(basename "$dir")
  [[ $case == .* ]] && continue
  out=$RESULTS/$case; mkdir -p "$out"

  # Oracle: the true package list as PURLs.
  python3 -I - "$meta" >"$out/purls.txt" <<'PY'
import json, sys
for p in json.load(open(sys.argv[1]))["truth"]:
    eco, name, ver = p["ecosystem"], p["name"], p["version"]
    if eco == "maven":
        g, a = name.split(":", 1)
        print(f"pkg:maven/{g}/{a}@{ver}")
    elif eco == "npm" and name.startswith("@"):
        scope, rest = name.split("/", 1)
        print(f"pkg:npm/%40{scope[1:]}/{rest}@{ver}")
    else:
        print(f"pkg:{eco}/{name}@{ver}")
PY
  if [ -s "$out/purls.txt" ]; then
    "$GRYPE" "purl:$out/purls.txt" -c "$HERE/grype-oracle.yaml" -o json >"$out/oracle.json" 2>"$out/oracle.err" || true
  else
    echo '{"matches":[]}' >"$out/oracle.json"
  fi

  # Baseline: plain Grype on the unpacked artifact.
  rm -rf "$out/unpacked"; mkdir -p "$out/unpacked"
  python3 -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$dir/artifact.zip" "$out/unpacked"
  "$GRYPE" "dir:$out/unpacked" -c "$HERE/grype-baseline.yaml" -o json >"$out/grype.json" 2>"$out/grype.err" || true
  rm -rf "$out/unpacked"

  # lambda-sca, with layers and runtime from meta.json when it names them.
  runtime=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("runtime",""))' "$meta")
  [ -n "$runtime" ] || runtime=$(runtime_for "$case")
  layer_args=()
  while IFS= read -r l; do
    [ -n "$l" ] && layer_args+=(--layer "$dir/$l")
  done < <(python3 -I -c 'import json,sys; print("\n".join(json.load(open(sys.argv[1])).get("layers",[])))' "$meta")
  start=$(date +%s.%N)
  code=0
  "$LSCA" scan --function "$dir/artifact.zip" "${layer_args[@]}" --runtime "$runtime" --db-dir "$DB" \
    --output json --fail-on none --allow-incomplete >"$out/lambda-sca.json" 2>"$out/lambda-sca.err" || code=$?
  end=$(date +%s.%N)
  printf 'exit=%s\nseconds=%.1f\n' "$code" "$(echo "$end - $start" | bc)" >"$out/meta.txt"

  # With the lockfile the bundle was built from, when the case ships one.
  lock=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("lockfile",""))' "$meta")
  if [ -n "$lock" ]; then
    "$LSCA" scan --function "$dir/artifact.zip" "${layer_args[@]}" --runtime "$runtime" --db-dir "$DB" \
      --lockfile "$dir/$lock" --output json --fail-on none >"$out/lambda-sca-lock.json" 2>"$out/lambda-sca-lock.err" || true
  fi
  echo "$case: exit $code"
done
