#!/usr/bin/env bash
# Scans public Lambda layers with lambda-sca (as a layer behind a minimal
# handler, as they are deployed) and with plain Grype on the unpacked layer.
# There is no oracle for these; the point is real-world behaviour.
# Usage: run.sh <work-dir> <lambda-sca> <grype> <db-dir>
set -euo pipefail
WORK=$1 LSCA=$2 GRYPE=$3 DB=$4
HERE=$(cd "$(dirname "$0")" && pwd)
export GRYPE_DB_CACHE_DIR=$DB
mkdir -p "$WORK/handler"
printf 'def lambda_handler(event, context):\n    return {}\n' >"$WORK/handler/lambda_function.py"
python3 -I -c 'import sys, zipfile; z = zipfile.ZipFile(sys.argv[1], "w"); z.write(sys.argv[2], "lambda_function.py"); z.close()' \
  "$WORK/function.zip" "$WORK/handler/lambda_function.py"

python3 -I -c 'import json, sys; [print(l["file"], l["url"], l["sha256"], l["runtime"]) for l in json.load(open(sys.argv[1]))["layers"]]' \
  "$HERE/layers.json" | while read -r file url sha runtime; do
  curl -fsSL -o "$WORK/$file" "$url"
  echo "$sha  $WORK/$file" | sha256sum --check --quiet
  out=$WORK/${file%.zip}; mkdir -p "$out"
  code=0
  "$LSCA" scan --function "$WORK/function.zip" --layer "$file=$WORK/$file" --runtime "$runtime" \
    --db-dir "$DB" --output json --fail-on none --allow-incomplete >"$out/lambda-sca.json" 2>"$out/lambda-sca.err" || code=$?
  rm -rf "$out/unpacked"; mkdir -p "$out/unpacked"
  python3 -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$WORK/$file" "$out/unpacked"
  "$GRYPE" "dir:$out/unpacked" -c "$HERE/../differential/grype-baseline.yaml" -o json >"$out/grype.json" 2>"$out/grype.err" || true
  rm -rf "$out/unpacked"
  python3 -I - "$file" "$out" "$code" <<'PY'
import collections, json, sys
name, out, code = sys.argv[1:4]
r = json.load(open(f"{out}/lambda-sca.json"))
g = json.load(open(f"{out}/grype.json"))
sev = collections.Counter(f["severity"] for f in r["findings"])
res = collections.Counter(f["resolution"] for f in r["findings"])
ev = collections.Counter(f["evidence"] for f in r["findings"])
pk = len({(p["name"], p["version"]) for p in r["packages"]})
gp = len({(m["artifact"]["name"], m["artifact"]["version"]) for m in g.get("matches", [])})
spots = [f'{b["kind"]}/{b["confidence"]} {b["path"]}' for b in r["blindSpots"]]
print(f"REAL {name}: exit {code}; {pk} packages; {len(r['findings'])} findings {dict(sev)} "
      f"resolution {dict(res)} evidence {dict(ev)}; grype {len(g.get('matches', []))} matches on {gp} packages; "
      f"complete={r['complete']}; blind spots {spots}")
PY
done
