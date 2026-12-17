import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

const [lockfile, manifestFile] = process.argv.slice(2);
if (!lockfile || !manifestFile) throw new Error('Supply the pinned Bun Keylab reference');

async function reference(path, limit, expectedBlob) {
  const bytes = await readFile(path);
  assert.ok(bytes.length <= limit);
  const gitBlob = createHash('sha1').update('blob ' + bytes.length + '\0').update(bytes).digest('hex');
  assert.equal(gitBlob, expectedBlob);
  return { bytes, evidence: { gitBlob, sha256: createHash('sha256').update(bytes).digest('hex'), size: bytes.length } };
}

const lock = await reference(lockfile, 8 * 1024 * 1024, '7d7966033a73fc3e4c7a63e854ae07b175ebc4e2');
const manifest = await reference(manifestFile, 1024 * 1024, '2f6427572a458dc4ce4e4587907626b58eba5dcf');
const declared = JSON.parse(manifest.bytes);
assert.equal(declared.name, 'keylab');
assert.equal(declared.dependencies.jose, '6.2.3');
assert.match(lock.bytes.toString('utf8'), /"lockfileVersion"\s*:\s*1\s*,/);

const root = await mkdtemp(join(tmpdir(), 'cryptobridge-bun-keylab-'));
try {
  await writeFile(join(root, 'package.json'), manifest.bytes);
  await writeFile(join(root, 'bun.lock'), lock.bytes);
  const result = await inventory(root);
  assert.deepEqual(result.lockfiles, [{ file: 'bun.lock', status: 'partial' }]);
  assert.equal(result.graph, null);
  assert.deepEqual(result.resolved, []);
  assert.equal(result.lockfileGraphs?.length, 1);
  const graph = result.lockfileGraphs[0];
  assert.equal(graph.file, 'bun.lock');
  assert.equal(graph.format, 'bun-text-v1');
  assert.equal(graph.status, 'partial');
  assert.ok(graph.recordCount > 0 && graph.unresolvedCount > 0);
  assert.ok(result.lockfilePackages.some(item => item.name === 'jose' && item.version === '6.2.3'));
  assert.deepEqual(graph.traces.find(item => item.name === 'jose'), {
    name: 'jose', version: '6.2.3', descriptor: 'jose', path: ['jose'], reachable: true
  });
  assert.ok(result.warnings.includes('Bun text v1 lockfile evidence and flat exact-version traces only; installed dependency graph unavailable'));
  assert.doesNotMatch(JSON.stringify(result), /https?:\/\/|sha512-/);
  console.log(JSON.stringify({
    repository: 'authdog/keylab', revision: 'b786517d260a36431233107543a1ae0b6d1bc141',
    manifest: manifest.evidence, lockfile: lock.evidence, lockfileVersion: 1,
    graphAccepted: true, coverage: 'partial', graph
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
