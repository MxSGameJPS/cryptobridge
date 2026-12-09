import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

const [lockfile, manifestFile] = process.argv.slice(2);
if (!lockfile || !manifestFile) throw new Error('Supply the pinned OpenZiti lockfile and manifest');

async function reference(path, limit, expectedBlob) {
  const bytes = await readFile(path);
  assert.ok(bytes.length <= limit);
  const gitBlob = createHash('sha1').update('blob ' + bytes.length + '\0').update(bytes).digest('hex');
  assert.equal(gitBlob, expectedBlob);
  return { bytes, evidence: { gitBlob, sha256: createHash('sha256').update(bytes).digest('hex'), size: bytes.length } };
}

const lock = await reference(lockfile, 8 * 1024 * 1024, 'dd3802f94e36cc204f659af3ddc36ade33403032');
const manifest = await reference(manifestFile, 1024 * 1024, '09aa1afa7d87bb421f19fcd1ce40196e29603201');
assert.equal(JSON.parse(manifest.bytes).dependencies.jsonwebtoken, '^9.0.0');

const expected = [
  { name: 'jsonwebtoken', version: '9.0.2', descriptor: 'jsonwebtoken@npm:^9.0.0', path: ['jsonwebtoken@npm:^9.0.0'], reachable: true },
  { name: 'jws', version: '3.2.2', descriptor: 'jws@npm:^3.2.2', path: ['jsonwebtoken@npm:^9.0.0', 'jws@npm:^3.2.2'], reachable: true },
  { name: 'jwa', version: '1.4.1', descriptor: 'jwa@npm:^1.4.1', path: ['jsonwebtoken@npm:^9.0.0', 'jws@npm:^3.2.2', 'jwa@npm:^1.4.1'], reachable: true }
];

const root = await mkdtemp(join(tmpdir(), 'cryptobridge-yarn-modern-upstream-'));
try {
  await writeFile(join(root, 'package.json'), manifest.bytes);
  await writeFile(join(root, 'yarn.lock'), lock.bytes);
  const result = await inventory(root);
  assert.deepEqual(result.lockfiles, [{ file: 'yarn.lock', status: 'partial' }]);
  assert.equal(result.graph, null);
  assert.deepEqual(result.resolved, []);
  assert.equal(result.lockfileGraphs.length, 1);
  const graph = result.lockfileGraphs[0];
  assert.equal(graph.format, 'modern-v8');
  assert.equal(graph.status, 'partial');
  const observed = expected.map(item => graph.traces.find(trace => trace.descriptor === item.descriptor));
  assert.deepEqual(observed, expected);
  for (const item of expected) assert.ok(result.lockfilePackages.some(pkg => pkg.name === item.name && pkg.version === item.version));
  assert.doesNotMatch(JSON.stringify(graph), /https?:\/\/|sha512-|node_modules/);
  console.log(JSON.stringify({
    repository: 'openziti/ziti-browzer-bootstrapper',
    revision: '99a7ac9a6bb53ae3692fb9e83291bd6ce3d872dd',
    manifest: manifest.evidence,
    lockfile: lock.evidence,
    fixture: 'unmodified upstream manifest and lockfile only; no dependency installation',
    expected,
    observed,
    recordCount: graph.recordCount,
    edgeCount: graph.edgeCount,
    unresolvedCount: graph.unresolvedCount,
    unsupportedCount: graph.unsupportedCount,
    coverage: 'partial'
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
