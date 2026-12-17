import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

const [lockfile, manifestFile] = process.argv.slice(2);
if (!lockfile || !manifestFile) throw new Error('Supply the pinned Bun NextAuth fixture');

async function reference(path, limit, expectedBlob) {
  const bytes = await readFile(path);
  assert.ok(bytes.length <= limit);
  const gitBlob = createHash('sha1').update('blob ' + bytes.length + '\0').update(bytes).digest('hex');
  assert.equal(gitBlob, expectedBlob);
  return { bytes, evidence: { gitBlob, sha256: createHash('sha256').update(bytes).digest('hex'), size: bytes.length } };
}

const lock = await reference(lockfile, 8 * 1024 * 1024, 'a51bb49de197e8a17fc7ebd858ee1b48837bad62');
const manifest = await reference(manifestFile, 1024 * 1024, '2246398a0891a0b2c42189ffda6c5721d29071d5');
const declared = JSON.parse(manifest.bytes);
assert.equal(declared.name, 'next');
assert.equal(declared.dependencies['next-auth'], '5.0.0-beta.25');
const root = await mkdtemp(join(tmpdir(), 'cryptobridge-bun-nextauth-'));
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
  assert.ok(graph.recordCount > 0 && graph.edgeCount > 0 && graph.unresolvedCount > 0);
  assert.ok(graph.unsupportedCount > 0);
  assert.ok(result.lockfilePackages.some(item => item.name === 'jose' && item.version === '5.10.0'));
  assert.deepEqual(graph.traces.find(item => item.name === 'jose'), {
    name: 'jose', version: '5.10.0', descriptor: 'jose', path: [], reachable: false
  });
  assert.ok(result.warnings.includes('Bun text v1 lockfile evidence and flat exact-version traces only; installed dependency graph unavailable'));
  assert.doesNotMatch(JSON.stringify(result), /https?:\/\/|sha512-/);
  console.log(JSON.stringify({
    repository: 'oven-sh/bun', revision: '6bafe2602e9a24ad9072664115bc7fd195cf3211',
    directory: 'test/js/third_party/next-auth/fixture',
    manifest: manifest.evidence, lockfile: lock.evidence,
    graphAccepted: true, coverage: 'partial', graph
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
