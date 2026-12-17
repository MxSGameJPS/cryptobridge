#!/usr/bin/env bash
set -euo pipefail
out=$(realpath "$1")
export GITHUB_SHA=7e8502ad4444b7d224086b079008f152e6aa6724 GITHUB_WORKSPACE="$PWD" RUNNER_TEMP="$out/wk" PLAYWRIGHT_BROWSERS_PATH="$out/pw"
mkdir -p "$out/browser" "$RUNNER_TEMP" "$out/ff-docker"
cp reference/browser/package*.json "$out/browser/"
npm ci --prefix "$out/browser" --ignore-scripts --no-audit --no-fund
pw="$out/browser/node_modules/playwright-core"
node "$pw/cli.js" install --only-shell chromium
node scripts/browser-webcrypto.js chromium "$pw/index.mjs" "$out/chromium.json"
node "$pw/cli.js" install firefox
python3 - <<'PY'
import yaml,subprocess
for s in yaml.safe_load(open('.github/workflows/ci.yml'))['jobs']['browser-webcrypto']['steps']:
    if s.get('if')=="matrix.engine == 'webkit'" and s.get('run'):
        subprocess.run(['bash','-c',s['run'].replace('cb-webkitgtk-reference','cb-eval-7e8502a-webkitgtk')],check=True,timeout=600)
PY
timeout 130 docker run --rm --init --network none --cap-drop ALL --security-opt no-new-privileges -e GITHUB_SHA=7e8502ad4444b7d224086b079008f152e6aa6724 -e PLAYWRIGHT_BROWSERS_PATH=/pw -v "$PWD:/checkout:ro" -v "$out/pw:/pw:ro" -v "$out/browser:/browser:ro" -v "$out/ff-docker:/out:rw" -v "$(realpath /lib/x86_64-linux-gnu/libasound.so.2):/usr/lib/x86_64-linux-gnu/libasound.so.2:ro" -v "$(realpath "$(command -v node)"):/usr/local/bin/node:ro" -w /checkout cb-eval-7e8502a-webkitgtk dbus-run-session -- xvfb-run -a node scripts/browser-webcrypto.js firefox /browser/node_modules/playwright-core/index.mjs /out/final.json > "$out/ff-docker-final.log" 2>&1

