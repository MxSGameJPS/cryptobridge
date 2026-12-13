#!/usr/bin/env bash
set -eu
export GITHUB_SHA=7e8502ad4444b7d224086b079008f152e6aa6724
out=$(realpath "$1")
mkdir -p "$out"/{replay,layout/scripts,auto}
run() {
  local name=$1
  shift
  local status=0
  timeout 300 "$@" > "$out/replay/$name.txt" 2>&1 || status=$?
  echo "$name $status"
}
run claude node scripts/revalidate-claude.js "$out/claude"
run codex24 node scripts/revalidate-codex.js "$out/codex24"
run codex22 env PATH="$out/node22/node_modules/node-linux-x64/bin:$PATH" node scripts/revalidate-codex.js "$out/codex22"
for key in lf r3 r4; do ln -s "$PWD" "$out/layout/$key"; done
for file in reviews/claude-opus-fase1*-evidence/cli-bridge-adapted*.mjs; do
  cp "$file" "$out/layout/scripts/"
  name=$(basename "$file")
  run "$name" node "$out/layout/scripts/$name"
done
run round2 node reviews/claude-opus-fase1-evidence/round2-gate.mjs "$PWD"
run mcp2 node reviews/claude-opus-fase1-evidence/mcp-probe.mjs "$PWD"
run mcp3 node reviews/claude-opus-fase1-r3-evidence/mcp-r3.mjs "$PWD"
run mcp4 node reviews/claude-opus-fase1-r4-evidence/mcp-r3.mjs "$PWD"
run mcp4p node reviews/claude-opus-fase1-r4-evidence/mcp-r4-param.mjs "$PWD"
run auto node scripts/self-inventory-gate.js "$out/auto"
run perf node reviews/claude-opus-evidence/perf-probes.mjs
run heavy node reviews/claude-opus-evidence/perf-probes.mjs --heavy
run p08 node scripts/discovery-p08.js
run escala node reviews/codex-astra-evidence/escala.mjs "$PWD"
run worker node scripts/scan-worker-resources.js
run lab node packages/cli/index.js lab 5
run benchmark node packages/cli/index.js benchmark 20 5 3 1024
dir=$(node reviews/claude-opus-fase1-evidence/flood.mjs)
status=0
node packages/cli/index.js scan "$dir" > "$out/flood.json" || status=$?
echo "flood $status"

