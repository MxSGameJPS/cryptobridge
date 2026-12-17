#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 4 ]; then
  echo 'Usage: bash scripts/preview-npm12.sh <repository> <normalized-source> <canonical-preview> <new-work-directory>' >&2
  exit 2
fi
root=$(cd "$1" && pwd)
source=$(cd "$2" && pwd)
canonical=$(cd "$3" && pwd)
mkdir "$4"
work=$(cd "$4" && pwd)
tool="$work/npm-tool"
archives="$work/archives"
evidence="$canonical/npm12"
mkdir "$tool" "$archives" "$evidence" "$work/toolkit" "$work/runtime" "$work/project"

npm_archive="$tool/npm-12.2.3.tgz"
npm_integrity='a2f98d4517bbe89bdca7513a88e78f43a1fd66be1730eaea81f69e18d86d46f3f75d29762e8fdaf42d4de7f8d194b2ebb2a09e9bfa268067591e96796baca7d5'
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --retry 2 --max-time 60 --max-filesize 33554432 'https://registry.npmjs.org/npm/-/npm-12.2.3.tgz' -o "$npm_archive"
printf '%s  %s\n' "$npm_integrity" "$npm_archive" | sha512sum --check --strict
printf '%s  npm-12.2.3.tgz\n' "$npm_integrity" > "$evidence/npm-bootstrap.sha512"
tar -xzf "$npm_archive" --no-same-owner --no-same-permissions -C "$tool"
node -e "const assert=require('node:assert/strict'); const p=require(process.argv[1]); assert.equal(p.name,'npm'); assert.equal(p.version,'12.2.3');" "$tool/package/package.json"
npm12() { node "$tool/package/bin/npm-cli.js" "$@"; }
version=$(npm12 --version)
test "$version" = 12.2.3
printf '%s\n' "$version" > "$evidence/npm-version.txt"
node --version > "$evidence/node-version.txt"

npm12 pack "$source" --ignore-scripts --json --pack-destination "$archives" > "$evidence/toolkit-pack.json"
npm12 pack "$source/runtime" --ignore-scripts --json --pack-destination "$archives" > "$evidence/runtime-pack.json"
shopt -s nullglob
packed=("$archives"/*.tgz)
test "${#packed[@]}" -eq 2
for package in toolkit runtime; do
  if [ "$package" = runtime ]; then
    manifest="$source/runtime/package.json"
    metadata="$canonical/runtime-pack.json"
  else
    manifest="$source/package.json"
    metadata="$canonical/pack.json"
  fi
  packageName=$(node -p 'require(process.argv[1]).name' "$manifest")
  packageVersion=$(node -p 'require(process.argv[1]).version' "$manifest")
  name="$packageName-$packageVersion.tgz"
  test -f "$canonical/$name"
  archive="$archives/$name"
  test -f "$archive"
  tar -xOf "$archive" package/package.json | node --input-type=module -e "import assert from 'node:assert/strict';import {readFileSync} from 'node:fs';const p=JSON.parse(readFileSync(0,'utf8'));assert.equal(p.name,process.argv[1]);assert.equal(p.version,process.argv[2]);assert.equal(p.private,true);assert.equal(p.publishConfig,undefined);" "$packageName" "$packageVersion"
  if [ "$package" = runtime ]; then
    npm12 install --prefix "$work/$package" --offline --ignore-scripts --no-audit --no-fund "$archive"
  else
    npm12 install --prefix "$work/$package" --registry=https://registry.npmjs.org --ignore-scripts --no-audit --no-fund "$archive"
  fi
  npm12 ls --prefix "$work/$package" --all --json > "$evidence/$package-dependencies.json"
  installed="$work/$package/node_modules/$packageName"
  integrity=$(node -e "const {createHash}=require('node:crypto');const {readFileSync}=require('node:fs');process.stdout.write('sha512-'+createHash('sha512').update(readFileSync(process.argv[1])).digest('base64'));" "$archive")
  node "$root/scripts/preview-files.js" "$archive" "$installed" "$integrity" "$evidence/$package-files.json"
  node "$root/scripts/preview-files.js" "$canonical/$name" "$installed" "$(node -p 'require(process.argv[1])[0].integrity' "$metadata")" "$evidence/$package-canonical-files.json"
done

node --input-type=module -e "import assert from 'node:assert/strict';import {readdirSync,readFileSync} from 'node:fs';import {join} from 'node:path';const base=process.argv[1];const modules=join(base,'node_modules');assert.deepEqual(readdirSync(modules).filter(n=>!n.startsWith('.')).sort(),['cryptobridge-runtime-research']);const manifest=JSON.parse(readFileSync(join(modules,'cryptobridge-runtime-research','package.json'),'utf8'));assert.equal(manifest.version,'0.1.0');for(const field of ['dependencies','optionalDependencies','peerDependencies'])assert.equal(Object.keys(manifest[field]??{}).length,0);" "$work/runtime"
printf '{}\n' > "$work/project/package.json"
printf 'const value = 1;\n' > "$work/project/source.js"
printf '{"version":"fixture","statuses":{}}\n' > "$work/project/policy.json"
(
  cd "$work/toolkit"
  node --input-type=module -e "import assert from 'node:assert/strict';import {inventory,scan} from 'cryptobridge-research';const root=process.argv[1];const result=await inventory(root);assert.deepEqual(result.warnings,[]);assert.equal(result.incomplete,undefined);const report=await scan(root);assert.deepEqual(report.skipped,[]);assert.equal(report.coverage.truncated,false);" "$work/project"
  for mode in --strict --investigative; do
    status=0
    ./node_modules/.bin/cryptobridge check "$work/project" --policy "$work/project/policy.json" "$mode" --max-duration-ms 1 > "$evidence/${mode#--}-budget.json" || status=$?
    test "$status" -eq 2
    node -e "const assert=require('node:assert/strict');const r=require(process.argv[1]);assert.equal(r.inventory.incomplete,true);assert.equal(r.check.incomplete,true);assert.equal(r.check.outcome,'inconclusive');" "$evidence/${mode#--}-budget.json"
  done
)
(
  cd "$work/runtime"
  node --input-type=module -e "import assert from 'node:assert/strict';import {createBridge} from 'cryptobridge-runtime-research';const bridge=createBridge({allowedSuites:['ed25519']});const {privateKey,publicKey}=bridge.generate('ed25519');const data=Buffer.from('npm 12 runtime check');const signature=bridge.sign('ed25519',privateKey,data);assert.equal(bridge.verify('ed25519',publicKey,data,signature),true);assert.equal(bridge.verify('ed25519',publicKey,Buffer.from('different'),signature),false);"
)
(cd "$archives" && sha256sum ./*.tgz) > "$evidence/SHA256SUMS"
echo 'npm 12 private packaging, file equality, inventory, policy gates and Runtime independence verified'
