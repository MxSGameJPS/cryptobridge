import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

const [fixture] = process.argv.slice(2);
if (!fixture) throw new Error('Supply the pinned Bun text v1 reference lockfile');
const source = await readFile(fixture);
assert.ok(source.length <= 8 * 1024 * 1024);
const blob = createHash('sha1').update('blob ' + source.length + '\0').update(source).digest('hex');
assert.equal(blob, 'be4ab107ae9e4cdd7a4ca6cc6d0c79f6d6c0d3e0');
const sha256 = createHash('sha256').update(source).digest('hex');
assert.equal(sha256, '5c23e1735e8d5cd76ae7cc94f1ea0e9b58cefe690eeee3ee9306fa27f6a49030');

const expected = [
  ['jsonwebtoken', '9.0.2'],
  ['jwa', '1.4.2'],
  ['jws', '3.2.2']
];

const root = await mkdtemp(join(tmpdir(), 'cryptobridge-bun-reference-'));
try {
  await writeFile(join(root, 'package.json'), '{}');
  await writeFile(join(root, 'bun.lock'), source);
  const result = await inventory(root);
  assert.deepEqual(result.lockfiles, [{ file: 'bun.lock', status: 'partial' }]);
  const observed = result.lockfilePackages.map(({ name, version }) => [name, version]);
  assert.deepEqual(observed, expected);
  assert.deepEqual(result.resolved, []);
  assert.equal(result.graph, null);
  assert.equal(result.lockfileGraphs, undefined);
  assert.ok(result.warnings.includes('Bun text v1 lockfile package evidence only; dependency graph unavailable'));
  assert.doesNotMatch(JSON.stringify(result), /https?:\/\/|sha512-/);
  console.log(JSON.stringify({
    repository: 'oven-sh/bun',
    revision: '6bafe2602e9a24ad9072664115bc7fd195cf3211',
    gitBlob: blob,
    sha256,
    bytes: source.length,
    expected,
    observed,
    graphDeclined: true,
    coverage: 'partial'
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
