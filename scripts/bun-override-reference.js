import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

const [lockfile, manifestFile] = process.argv.slice(2);
if (!lockfile || !manifestFile) throw new Error('Supply the pinned Bun test workspace fixture');

async function reference(path, limit, expectedBlob) {
  const bytes = await readFile(path);
  assert.ok(bytes.length <= limit);
  const gitBlob = createHash('sha1').update('blob ' + bytes.length + '\0').update(bytes).digest('hex');
  assert.equal(gitBlob, expectedBlob);
  return { bytes, evidence: { gitBlob, sha256: createHash('sha256').update(bytes).digest('hex'), size: bytes.length } };
}

const lock = await reference(lockfile, 8 * 1024 * 1024, 'd5dc61d49f02eb7e5433a3c791b08d8d96623f12');
const manifest = await reference(manifestFile, 1024 * 1024, '8b302e35dcaf6abdbf033798e747d2dbd8a91c05');
const declared = JSON.parse(manifest.bytes);
assert.equal(declared.name, 'test');
assert.equal(declared.dependencies.jsonwebtoken, '9.0.2');
assert.equal(declared.dependencies.jws, '4.0.0');
assert.ok(Object.hasOwn(declared, 'resolutions'));
assert.match(lock.bytes.toString('utf8'), /"overrides"\s*:/);
assert.match(lock.bytes.toString('utf8'), /"jsonwebtoken\/jws"\s*:/);

const expected = [['jsonwebtoken', '9.0.2'], ['jws', '4.0.0'], ['jws', '3.2.2'], ['jwa', '2.0.0']];
const root = await mkdtemp(join(tmpdir(), 'cryptobridge-bun-override-'));
try {
  await writeFile(join(root, 'package.json'), manifest.bytes);
  await writeFile(join(root, 'bun.lock'), lock.bytes);
  const result = await inventory(root);
  assert.deepEqual(result.lockfiles, [{ file: 'bun.lock', status: 'partial' }]);
  assert.equal(result.graph, null);
  assert.deepEqual(result.resolved, []);
  assert.equal(result.lockfileGraphs, undefined);
  assert.ok(result.warnings.includes('Bun text v1 lockfile package evidence only; dependency graph unavailable'));
  const observed = expected.map(([name, version]) => {
    const entry = result.lockfilePackages.find(item => item.name === name && item.version === version);
    return entry && [entry.name, entry.version];
  });
  assert.deepEqual(observed, expected);
  assert.doesNotMatch(JSON.stringify(result), /https?:\/\/|sha512-/);
  console.log(JSON.stringify({
    repository: 'oven-sh/bun', revision: '6bafe2602e9a24ad9072664115bc7fd195cf3211', directory: 'test',
    manifest: manifest.evidence, lockfile: lock.evidence, expected, observed,
    graphDeclined: true, coverage: 'partial'
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
