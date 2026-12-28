import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

async function fixture(path, expectedBlob, maxBytes) {
  const bytes = await readFile(path);
  assert.ok(bytes.length <= maxBytes);
  const blob = createHash('sha1').update('blob ' + bytes.length + '\0').update(bytes).digest('hex');
  assert.equal(blob, expectedBlob);
  return { bytes, blob, sha256: createHash('sha256').update(bytes).digest('hex') };
}

const [manifestPath, lockPath] = process.argv.slice(2);
if (!manifestPath || !lockPath) throw new Error('Supply the pinned Unstorage manifest and lockfile');
const manifest = await fixture(manifestPath, '288a81454a21663d57f180bd17a51558beac1679', 1024 * 1024);
const lock = await fixture(lockPath, '314d9969f4863d3b746f90ab463f12fdf9641643', 8 * 1024 * 1024);

assert.equal(manifest.sha256, 'bbc8817633820157c976e934d451d3c916ec4678cbf3f34c64f64cde35124091');
assert.equal(lock.sha256, 'a99d79db9dc238e86207521a0ffcbf243cf3b703ec18475b38164dc95caa7029');

const expectedPackages = [
  ['cookie-signature', '1.0.6'], ['crypto-js', '4.2.0'], ['jsonwebtoken', '9.0.2'], ['jwa', '1.4.1'],
  ['jwa', '2.0.0'], ['jws', '3.2.2'], ['jws', '4.0.0'], ['node-forge', '1.3.1']
];
const expectedTrace = {
  name: 'crypto-js', version: '4.2.0', descriptor: 'crypto-js@4.2.0',
  path: ['@upstash/redis@1.34.8', 'crypto-js@4.2.0'], reachable: true
};
const root = await mkdtemp(join(tmpdir(), 'cryptobridge-pnpm-positive-'));
try {
  await writeFile(join(root, 'package.json'), manifest.bytes);
  await writeFile(join(root, 'pnpm-lock.yaml'), lock.bytes);
  const result = await inventory(root);
  assert.deepEqual(result.lockfiles, [{ file: 'pnpm-lock.yaml', status: 'partial' }]);
  const observedPackages = result.lockfilePackages.map(({ name, version }) => [name, version]);
  assert.deepEqual(observedPackages, expectedPackages);
  assert.equal(result.graph, null);
  assert.deepEqual(result.resolved, []);
  const graph = result.lockfileGraphs[0];
  assert.equal(graph.format, 'pnpm-v9');
  assert.equal(graph.status, 'partial');
  const observedTrace = graph.traces.find(trace => trace.descriptor === expectedTrace.descriptor);
  assert.deepEqual(observedTrace, expectedTrace);
  for (const name of ['jsonwebtoken', 'node-forge']) {
    assert.ok(!graph.traces.some(trace => trace.name === name));
    assert.ok(result.lockfilePackages.some(item => item.name === name));
  }
  assert.doesNotMatch(JSON.stringify(graph), /https?:\/\/|sha512-|node_modules/);
  console.log(JSON.stringify({
    repository: 'unjs/unstorage',
    revision: '94e0e10fad266fe373e996df5385a26e0662d5cf',
    inputs: [manifest, lock].map(({ bytes, blob, sha256 }) => ({ bytes: bytes.length, blob, sha256 })),
    expectedPackages, observedPackages, expectedTrace, observedTrace,
    excludedMetadataPackages: ['jsonwebtoken', 'node-forge'],
    coverage: 'partial',
    recordCount: graph.recordCount, edgeCount: graph.edgeCount,
    unresolvedCount: graph.unresolvedCount, unsupportedCount: graph.unsupportedCount
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
