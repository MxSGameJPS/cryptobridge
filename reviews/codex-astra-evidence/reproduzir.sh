#!/usr/bin/env bash
set -euo pipefail
evidence=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$evidence" rev-parse --show-toplevel)
revision=fe7c82c0e05aa9b9eaedea810de2a43d9575ebe2
work=$(mktemp -d)
mkdir -p "$work/src" "$work/log"
echo "Área temporária e resultados: $work"
git -C "$repo" archive "$revision" | tar -x -C "$work/src"
cd "$work/src"
export npm_config_cache="$work/npm-cache"
npm ci --ignore-scripts > "$work/log/install.txt" 2>&1
npm audit --json > "$work/log/audit.json" || echo "npm audit retornou um código diferente de zero; consulte audit.json" >&2
npm test > "$work/log/test.txt" 2>&1
node --test --experimental-test-coverage --test-coverage-include='packages/**/*.js' > "$work/log/coverage.txt" 2>&1
npm install --prefix "$work/node22" --ignore-scripts --no-audit --no-fund node-linux-x64@22.22.0 > "$work/log/node22-install.txt" 2>&1
node22="$work/node22/node_modules/node-linux-x64/bin"
PATH="$node22:$PATH" node --test > "$work/log/test22.txt" 2>&1
node "$evidence/corpus.mjs" . > "$work/log/corpus.json"
node "$evidence/suites.mjs" . > "$work/log/suites24.json"
"$node22/node" "$evidence/suites.mjs" . > "$work/log/suites22.json"
node "$evidence/escala.mjs" . > "$work/log/escala.json"
node packages/cli/index.js lab 5 > "$work/log/lab.json"
node packages/cli/index.js benchmark 20 5 3 1024 > "$work/log/benchmark.json"
node scripts/runtime-package.js "$work/runtime-doc"
python3 "$evidence/links.py" . > "$work/log/links.json"
python3 "$evidence/links.py" "$work/runtime-doc" > "$work/log/links-runtime.json"
python3 "$evidence/validacao.py" . "$work/ci"
node scripts/revalidate-claude.js "$work/comparacao" > "$work/log/revalidacao.txt"
timeout 140 node reviews/claude-opus-evidence/perf-probes.mjs > "$work/log/perf-original.txt"
timeout 140 node reviews/claude-opus-evidence/perf-probes.mjs --heavy > "$work/log/perf-heavy.txt"
node scripts/discovery-resources.js > "$work/log/recursos.json"
node "$evidence/fluxo.mjs" . > "$work/log/fluxo.json"
(cd "$repo" && python3 "$evidence/fontes.py") > "$work/log/fontes.json"
python3 "$evidence/consolidar.py" "$work" "$work/resultados"
echo "Resultados: $work/resultados"

