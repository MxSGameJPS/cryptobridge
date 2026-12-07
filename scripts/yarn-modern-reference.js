import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

const [fixture] = process.argv.slice(2);
if (!fixture) throw new Error('Supply the pinned Yarn Modern v8 reference lockfile');
const source = await readFile(fixture);
assert.ok(source.length <= 8 * 1024 * 1024);
const blob = createHash('sha1').update('blob ' + source.length + '\0').update(source).digest('hex');
assert.equal(blob, '6f1407ecf2cd139307aa48d626aa3459511ed432');
const sha256 = createHash('sha256').update(source).digest('hex');
assert.equal(sha256, '38ed16896134c2ae127528285776e10d3c12421988096065bcae677ddc048141');

const expected = [
  ['md5', '2.3.0'],
  ['node-forge', '1.3.1']
];

const root = await mkdtemp(join(tmpdir(), 'cryptobridge-yarn-modern-reference-'));
try {
  await writeFile(join(root, 'package.json'), '{}');
  await writeFile(join(root, 'yarn.lock'), source);
  const result = await inventory(root);
  assert.deepEqual(result.lockfiles, [{ file: 'yarn.lock', status: 'partial' }]);
  const observed = result.lockfilePackages.map(({ name, version }) => [name, version]);
  assert.deepEqual(observed, expected);
  assert.deepEqual(result.resolved, []);
  assert.equal(result.graph, null);
  assert.ok(result.warnings.includes('Yarn Modern v8 lockfile evidence and selector traces only; installed dependency graph unavailable'));
  assert.equal(result.lockfileGraphs[0].format, 'modern-v8');
  assert.ok(result.lockfileGraphs[0].traces.every(item => !item.reachable));
  assert.doesNotMatch(JSON.stringify(result), /https?:\/\/|sha512-/);
  console.log(JSON.stringify({
    repository: 'yarnpkg/berry',
    revision: 'a9edb7777f04ba16f51503ef6775325b353b67cc',
    gitBlob: blob,
    sha256,
    bytes: source.length,
    expected,
    observed,
    coverage: 'partial'
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
