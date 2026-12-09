import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

const [lockfile, manifestFile] = process.argv.slice(2);
if (!lockfile || !manifestFile) throw new Error('Supply the pinned Bun configVersion reference');

async function reference(path, limit, expectedBlob) {
  const bytes = await readFile(path);
  assert.ok(bytes.length <= limit);
  const gitBlob = createHash('sha1').update('blob ' + bytes.length + '\0').update(bytes).digest('hex');
  assert.equal(gitBlob, expectedBlob);
  return { bytes, evidence: { gitBlob, sha256: createHash('sha256').update(bytes).digest('hex'), size: bytes.length } };
}

const lock = await reference(lockfile, 8 * 1024 * 1024, 'dc8639958733a4851d655462ad354d212310a05e');
const manifest = await reference(manifestFile, 1024 * 1024, '23340675a2619edfa4d9cd6ee9e8dffe1fc9edfa');
const declared = JSON.parse(manifest.bytes);
assert.equal(declared.name, 'serverside-chat');
assert.equal(declared.dependencies.jose, '^6.1.0');
assert.match(lock.bytes.toString('utf8'), /"configVersion"\s*:\s*1\s*,/);

const root = await mkdtemp(join(tmpdir(), 'cryptobridge-bun-config-version-'));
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
  assert.ok(result.lockfilePackages.some(item => item.name === 'jose' && item.version === '6.2.12'));
  assert.deepEqual(graph.traces.find(item => item.name === 'jose'), {
    name: 'jose', version: '6.2.12', descriptor: 'jose', path: [], reachable: false
  });
  assert.ok(result.warnings.includes('Bun text v1 lockfile evidence and flat exact-version traces only; installed dependency graph unavailable'));
  assert.doesNotMatch(JSON.stringify(result), /https?:\/\/|sha512-/);
  console.log(JSON.stringify({
    repository: 'bwasti/serverside.chat', revision: 'e9087a9141846f67421564df07234b9201b5597d',
    manifest: manifest.evidence, lockfile: lock.evidence, configVersion: 1,
    graphAccepted: true, coverage: 'partial', graph
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
