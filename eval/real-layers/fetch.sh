#!/usr/bin/env bash
# Downloads every layer in a layer list (default: layers.json beside this
# script) into DIR and checks its SHA-256. A file already in DIR with the
# right checksum is kept, so a cached DIR needs no network.
# Usage: fetch.sh <dir> [layer-list.json]
set -euo pipefail
DIR=$1
HERE=$(cd "$(dirname "$0")" && pwd)
LIST=${2:-$HERE/layers.json}
mkdir -p "$DIR"
python3 -I -c 'import json, sys; [print(l["file"], l["url"], l["sha256"]) for l in json.load(open(sys.argv[1]))["layers"]]' \
  "$LIST" | while read -r file url sha; do
  if ! echo "$sha  $DIR/$file" | sha256sum --check --quiet --status 2>/dev/null; then
    curl -fsSL --retry 3 -o "$DIR/$file" "$url"
    echo "$sha  $DIR/$file" | sha256sum --check --quiet
  fi
  echo "ok $file"
done
