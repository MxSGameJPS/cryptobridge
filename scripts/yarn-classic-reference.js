import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

const [fixture] = process.argv.slice(2);
if (!fixture) throw new Error('Supply the pinned Yarn Classic reference lockfile');
const source = await readFile(fixture);
assert.ok(source.length <= 8 * 1024 * 1024);
const blob = createHash('sha1').update('blob ' + source.length + '\0').update(source).digest('hex');
assert.equal(blob, 'f432c813e6ac9973a923528b0411682a006884be');
const sha256 = createHash('sha256').update(source).digest('hex');
assert.equal(sha256, '80653a1a393d3747fc6aefe19d3feafc2a9f8249ba843d25c26273020b721cd9');

const expected = [
  ['asn1.js', '4.10.1'],
  ['elliptic', '6.4.0'],
  ['hash.js', '1.1.5'],
  ['tweetnacl', '0.14.5']
];

const root = await mkdtemp(join(tmpdir(), 'cryptobridge-yarn-reference-'));
try {
  await writeFile(join(root, 'package.json'), '{}');
  await writeFile(join(root, 'yarn.lock'), source);
  const result = await inventory(root);
  assert.deepEqual(result.lockfiles, [{ file: 'yarn.lock', status: 'partial' }]);
  assert.deepEqual(result.lockfilePackages.map(({ name, version }) => [name, version]), expected);
  assert.deepEqual(result.resolved, []);
  assert.equal(result.graph, null);
  assert.ok(result.warnings.includes('Yarn Classic lockfile evidence and selector traces only; installed dependency graph unavailable'));
  assert.equal(result.lockfileGraphs[0].status, 'partial');
  assert.ok(result.lockfileGraphs[0].traces.every(item => !item.reachable));
  const report = JSON.stringify(result);
  assert.doesNotMatch(report, /https?:\/\/|sha512-/);
  console.log(JSON.stringify({
    repository: 'yarnpkg/yarn',
    revision: '740c38c3a962c30ddb344a919bbfb7065620714b',
    gitBlob: blob,
    sha256,
    bytes: source.length,
    expected,
    observed: result.lockfilePackages.map(({ name, version }) => [name, version]),
    coverage: 'partial'
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
