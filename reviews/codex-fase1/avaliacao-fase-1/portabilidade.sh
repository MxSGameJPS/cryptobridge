#!/usr/bin/env bash
set -euo pipefail
out=$(realpath "$1")
sha=7e8502ad4444b7d224086b079008f152e6aa6724
umask 022
mkdir "$out/checkout-auto"
export GIT_INDEX_FILE="$out/index-auto"
git -C "$out/git" -c core.autocrlf=true read-tree "$sha"
git -C "$out/git" -c core.autocrlf=true checkout-index --all --prefix="$out/checkout-auto/"
unset GIT_INDEX_FILE
cd "$out/checkout-auto"
npm pack --ignore-scripts --json > "$out/pack-auto.json"
node scripts/runtime-package.js "$out/runtime-auto"
npm pack "$out/runtime-auto" --ignore-scripts --json > "$out/runtime-auto.json"
for file in *.tgz; do
  sha256sum "$file"
  cmp -- "$file" "$out/$file"
done

