import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { runtimeVersion } from './runtime-package.js';

const packageNames = ['cryptobridge-research', 'cryptobridge-runtime-research'];
const versions = {
  [packageNames[0]]: readJson(new URL('../package.json', import.meta.url)).version,
  [packageNames[1]]: runtimeVersion
};
const platformBuilds = ['ubuntu-latest-24', 'windows-latest-22', 'windows-latest-24', 'macos-latest-22', 'macos-latest-24'];

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/, ''));
}

function validate(value) {
  assert.deepEqual(Object.keys(value).sort(), [...packageNames].sort());
  for (const name of packageNames) {
    assert.equal(value[name].version, versions[name]);
    assert.match(value[name].sha256, /^[a-f0-9]{64}$/);
    assert.match(value[name].integrity, /^sha512-[A-Za-z0-9+/]+={0,2}$/);
  }
  return value;
}

function collect(root) {
  const result = {};
  for (const [name, metadata] of [[packageNames[0], 'pack.json'], [packageNames[1], 'runtime-pack.json']]) {
    const raw = readJson(join(root, metadata));
    const packs = Array.isArray(raw) ? raw : Object.values(raw);
    assert.equal(packs.length, 1);
    const [pack] = packs;
    assert.equal(pack.name, name);
    const version = versions[name];
    assert.equal(pack.version, version);
    assert.equal(pack.filename, name + '-' + version + '.tgz');
    const bytes = readFileSync(join(root, pack.filename));
    const integrity = 'sha512-' + createHash('sha512').update(bytes).digest('base64');
    assert.equal(integrity, pack.integrity);
    result[name] = { version, sha256: createHash('sha256').update(bytes).digest('hex'), integrity };
  }
  validate(result);
  writeFileSync(join(root, 'archive-digests.json'), JSON.stringify(result, null, 2) + '\n');
  return result;
}

function compare(root, revision) {
  assert.match(revision, /^[a-f0-9]{40}$/);
  const values = platformBuilds.map(platform => validate(readJson(join(root,
    'cryptobridge-platform-preview-' + platform + '-' + revision, 'archive-digests.json'))));
  for (let i = 1; i < values.length; i++) assert.deepEqual(values[i], values[0], platformBuilds[i]);
  return { revision, platforms: platformBuilds, packages: values[0] };
}

const args = process.argv.slice(2);
assert.ok(args.length === 1 || args.length === 3 && args[0] === '--compare');
console.log(JSON.stringify(args.length === 1 ? collect(args[0]) : compare(args[1], args[2])));
