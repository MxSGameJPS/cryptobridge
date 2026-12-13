#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 3 ]; then
  echo 'Usage: bash scripts/preview-pack.sh <source> <new-stage> <new-output>' >&2
  exit 2
fi
umask 022
root=$(cd "$1" && pwd)
mkdir "$2"
stage=$(cd "$2" && pwd)
mkdir "$3"
out=$(cd "$3" && pwd)
(
  cd "$root"
  cp -R package.json index.js index.d.ts packages policies doc README.md SECURITY.md LICENSE NOTICE "$stage/"
  mkdir "$stage/scripts"
  cp scripts/runtime-package.js "$stage/scripts/"
)
find "$stage" -type d -exec chmod 0755 {} +
find "$stage" -type f -exec chmod 0644 {} +
chmod 0755 "$stage/packages/cli/index.js"
node -e 'const p=require(process.argv[1]); if(p.private!==true || p.publishConfig!==undefined) throw Error("Preview must remain private");' "$stage/package.json"
npm pack "$stage" --ignore-scripts --json --pack-destination "$out" > "$out/pack.json"
node "$stage/scripts/runtime-package.js" "$stage/runtime"
node -e 'const p=require(process.argv[1]); if(p.private!==true || p.publishConfig!==undefined) throw Error("Preview must remain private");' "$stage/runtime/package.json"
npm pack "$stage/runtime" --ignore-scripts --json --pack-destination "$out" > "$out/runtime-pack.json"
