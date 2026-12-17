import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

const [lockfile, manifestFile] = process.argv.slice(2);
if (!lockfile || !manifestFile) throw new Error('Supply the pinned Bun v2 reference');

async function reference(path, limit, expectedBlob) {
  const bytes = await readFile(path);
  assert.ok(bytes.length <= limit);
  const gitBlob = createHash('sha1').update('blob ' + bytes.length + '\0').update(bytes).digest('hex');
  assert.equal(gitBlob, expectedBlob);
  return { bytes, evidence: { gitBlob, sha256: createHash('sha256').update(bytes).digest('hex'), size: bytes.length } };
}

const lock = await reference(lockfile, 8 * 1024 * 1024, '87d8713d29caa1b00f75363eddb0a9ec1a987d99');
const manifest = await reference(manifestFile, 1024 * 1024, 'f5cd343a864a552b01b7a6236d37e238dde4402f');
const declared = JSON.parse(manifest.bytes);
assert.equal(declared.name, '@tscircuit/cli');
assert.equal(declared.devDependencies.jose, '^6.1.0');
assert.match(lock.bytes.toString('utf8'), /"lockfileVersion"\s*:\s*2\s*,/);

const root = await mkdtemp(join(tmpdir(), 'cryptobridge-bun-v2-'));
try {
  await writeFile(join(root, 'package.json'), manifest.bytes);
  await writeFile(join(root, 'bun.lock'), lock.bytes);
  const result = await inventory(root);
  assert.deepEqual(result.lockfiles, [{ file: 'bun.lock', status: 'partial' }]);
  assert.equal(result.graph, null);
  assert.deepEqual(result.resolved, []);
  assert.equal(result.lockfileGraphs, undefined);
  assert.ok(result.lockfilePackages.some(item => item.name === 'jose' && item.version === '6.2.19'));
  assert.ok(result.lockfilePackages.some(item => item.name === 'jsonwebtoken' && item.version === '9.0.3'));
  assert.ok(result.warnings.includes('Bun text v2 lockfile package evidence only; dependency graph and integrity verification unavailable'));
  assert.doesNotMatch(JSON.stringify(result.lockfilePackages), /https?:\/\/|sha512-/);
  console.log(JSON.stringify({
    repository: 'tscircuit/cli', revision: '4fcddba41bb6d7b939056f805763fda14facf383',
    manifest: manifest.evidence, lockfile: lock.evidence, lockfileVersion: 2,
    coverage: 'partial', graphAccepted: false, packages: result.lockfilePackages
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
