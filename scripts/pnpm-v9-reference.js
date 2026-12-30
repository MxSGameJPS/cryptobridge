import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

const [fixture] = process.argv.slice(2);
if (!fixture) throw new Error('Supply the pinned pnpm v9 reference lockfile');
const source = await readFile(fixture);
assert.ok(source.length <= 8 * 1024 * 1024);
const blob = createHash('sha1').update('blob ' + source.length + '\0').update(source).digest('hex');
assert.equal(blob, '7211622b9add7ca45a9963927d8c18e8aa0726cb');
const sha256 = createHash('sha256').update(source).digest('hex');
assert.equal(sha256, '5a448f5a8f428fa77acdc83d7bd56ef23576a36342283842076b0a5a8b9e2901');

const expected = [
  ['apache-md5', '1.1.8'],
  ['bcryptjs', '2.4.3'],
  ['cookie-signature', '1.0.6'],
  ['jsonwebtoken', '9.0.0'],
  ['jwa', '1.4.1'],
  ['jws', '3.2.2'],
  ['tweetnacl', '0.14.5'],
  ['unix-crypt-td-js', '1.1.4']
];

const root = await mkdtemp(join(tmpdir(), 'cryptobridge-pnpm-reference-'));
try {
  await writeFile(join(root, 'package.json'), '{}');
  await writeFile(join(root, 'pnpm-lock.yaml'), source);
  const result = await inventory(root);
  assert.deepEqual(result.lockfiles, [{ file: 'pnpm-lock.yaml', status: 'partial' }]);
  const observed = result.lockfilePackages.map(({ name, version }) => [name, version]);
  assert.deepEqual(observed, expected);
  assert.deepEqual(result.resolved, []);
  assert.equal(result.graph, null);
  assert.equal(result.lockfileGraphs, undefined);
  assert.ok(result.warnings.includes('pnpm v9 lockfile package-key evidence only; dependency graph unavailable'));
  assert.doesNotMatch(JSON.stringify(result), /https?:\/\/|sha512-/);
  console.log(JSON.stringify({
    repository: 'pnpm/pnpm',
    revision: '789e7235ce2a7e528abdfe1e42afd643a3714d16',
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
