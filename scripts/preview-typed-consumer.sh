#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 6 ]; then
  echo 'Expected repository, preview evidence, empty consumer and three archives' >&2
  exit 2
fi
root=$(cd "$1" && pwd)
out=$(cd "$2" && pwd)
consumer=$(cd "$3" && pwd)
toolkit="$4"
runtime="$5"
parser="$6"
downloads=$(mktemp -d)
trap 'rm -rf "$downloads"' EXIT
node_types="$downloads/node-types-22.15.3.tgz"
undici_types="$downloads/undici-types-6.21.0.tgz"
node_integrity='sha512-lX7HFZeHf4QG/J7tBZqrCAXwz9J5RD56Y6MpP0eJkka8p+K0RY/yBTW7CYFJ4VGCclxqOLKmiGP5juQc6MKgcw=='
undici_integrity='sha512-iwDZqg0QAGrg9Rav5H4n0M64c3mkR59cJ6wQp+7C4nI0gsmExaedaYLNO44eT4AtBBwjbTiGPMlt2Md0T9H9JQ=='
parser_integrity=$(node -p "require(process.argv[1]).packages['node_modules/typescript'].integrity" "$root/package-lock.json")
toolkit_integrity=$(node -p 'require(process.argv[1])[0].integrity' "$out/pack.json")
runtime_integrity=$(node -p 'require(process.argv[1])[0].integrity' "$out/runtime-pack.json")

verify_archive() {
  node --input-type=module -e "import assert from 'node:assert/strict';import {readFileSync,lstatSync} from 'node:fs';import {createHash} from 'node:crypto';const [path,expected]=process.argv.slice(1);const stat=lstatSync(path);assert.ok(stat.isFile() && stat.size<=67108864);assert.equal('sha512-'+createHash('sha512').update(readFileSync(path)).digest('base64'),expected,'Archive integrity mismatch');" "$1" "$2"
}
fetch_archive() {
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --retry 2 --max-time 60 --max-filesize 16777216 "$1" -o "$2"
  verify_archive "$2" "$3"
}
test -z "$(ls -A "$consumer")"
verify_archive "$toolkit" "$toolkit_integrity"
verify_archive "$runtime" "$runtime_integrity"
verify_archive "$parser" "$parser_integrity"
fetch_archive 'https://registry.npmjs.org/@types/node/-/node-22.15.3.tgz' "$node_types" "$node_integrity"
fetch_archive 'https://registry.npmjs.org/undici-types/-/undici-types-6.21.0.tgz' "$undici_types" "$undici_integrity"

npm install --prefix "$consumer" --offline --ignore-scripts --no-audit --no-fund "$toolkit" "$runtime" "$parser" "$node_types" "$undici_types"
node --input-type=module - "$consumer" "$out" "$toolkit_integrity" "$runtime_integrity" "$parser_integrity" "$node_integrity" "$undici_integrity" <<'JS'
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [consumer, out, toolkit, runtime, parser, nodeTypes, undici] = process.argv.slice(2);
const read = path => JSON.parse(readFileSync(path, 'utf8'));
const lock = read(join(consumer, 'package-lock.json'));
const expected = [
  ['cryptobridge-research', read(join(out, 'pack.json'))[0].version, toolkit],
  ['cryptobridge-runtime-research', read(join(out, 'runtime-pack.json'))[0].version, runtime],
  ['typescript', '5.8.3', parser],
  ['@types/node', '22.15.3', nodeTypes],
  ['undici-types', '6.21.0', undici]
];
assert.deepEqual(Object.keys(lock.packages).filter(key => key !== '').sort(),
  expected.map(([name]) => 'node_modules/' + name).sort());
for (const [name, version, integrity] of expected) {
  const path = 'node_modules/' + name;
  const entry = lock.packages[path];
  const installed = read(join(consumer, path, 'package.json'));
  assert.equal(entry.version, version);
  assert.equal(entry.integrity, integrity);
  assert.match(entry.resolved, /^file:/);
  assert.equal(installed.name, name);
  assert.equal(installed.version, version);
}
writeFileSync(join(out, 'typed-consumer-integrity.json'), JSON.stringify({
  schemaVersion: '1.0', status: 'verified-local-archive-lock',
  packages: expected.map(([name, version, integrity]) => ({ name, version, integrity })),
  independentSignatureVerified: false, publicationAuthorized: false
}, null, 2) + '\n');
JS
