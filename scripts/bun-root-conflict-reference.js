import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

const [lockfile, manifestFile] = process.argv.slice(2);
if (!lockfile || !manifestFile) throw new Error('Supply the pinned Bun lockfile and manifest');

async function reference(path, limit, expectedBlob) {
  const bytes = await readFile(path);
  assert.ok(bytes.length <= limit);
  const gitBlob = createHash('sha1').update('blob ' + bytes.length + '\0').update(bytes).digest('hex');
  assert.equal(gitBlob, expectedBlob);
  return { bytes, evidence: { gitBlob, sha256: createHash('sha256').update(bytes).digest('hex'), size: bytes.length } };
}

const lock = await reference(lockfile, 8 * 1024 * 1024, '04ff1f0c82d23e77da4a0684a046580717a9b605');
const manifest = await reference(manifestFile, 1024 * 1024, '6f3f88b533e01dde3f0fdb145b589c98d6481276');
assert.equal(JSON.parse(manifest.bytes).name, 'guardsso');
assert.match(lock.bytes.toString('utf8'), /"workspaces":\s*\{\s*"":\s*\{\s*"name":\s*"sso"/);
const expected = [['argon2', '0.44.0'], ['jsonwebtoken', '9.0.2'], ['jwa', '1.4.2'], ['jws', '3.2.2']];
const root = await mkdtemp(join(tmpdir(), 'cryptobridge-bun-root-conflict-'));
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
    const entry = result.lockfilePackages.find(pkg => pkg.name === name && pkg.version === version);
    return entry && [entry.name, entry.version];
  });
  assert.deepEqual(observed, expected);
  console.log(JSON.stringify({
    repository: 'Baspla/guard', revision: 'a239f98559523acdaae0090fbf531a61f0bf45d3',
    manifest: manifest.evidence, lockfile: lock.evidence,
    rootIdentityConflict: { manifest: 'guardsso', lockfile: 'sso' },
    expected, observed, graphDeclined: true, coverage: 'partial'
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
