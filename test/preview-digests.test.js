import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm, readFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { runtimeVersion } from '../scripts/runtime-package.js';

test('R5-06 platform comparison rejects divergent or missing archive digests', async t => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-preview-digests-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const script = fileURLToPath(new URL('../scripts/preview-digests.js', import.meta.url));
  const revision = 'a'.repeat(40);
  const toolkit = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  const digest = { version: toolkit.version, sha256: 'b'.repeat(64), integrity: 'sha512-' + Buffer.alloc(64).toString('base64') };
  const value = { 'cryptobridge-research': digest, 'cryptobridge-runtime-research': { ...digest, version: runtimeVersion } };
  const paths = [];
  for (const platform of ['ubuntu-latest-24', 'windows-latest-22', 'windows-latest-24', 'macos-latest-22', 'macos-latest-24']) {
    const dir = join(root, 'cryptobridge-platform-preview-' + platform + '-' + revision);
    await mkdir(dir);
    const path = join(dir, 'archive-digests.json');
    paths.push(path);
    await writeFile(path, JSON.stringify(value));
  }
  const run = () => spawnSync(process.execPath, [script, '--compare', root, revision], { encoding: 'utf8', timeout: 10000 });
  const good = run();
  assert.ifError(good.error);
  assert.equal(good.status, 0, good.stderr);
  assert.deepEqual(JSON.parse(good.stdout).packages, value);
  await writeFile(paths[1], JSON.stringify({ ...value, 'cryptobridge-research': { ...digest, sha256: 'c'.repeat(64) } }));
  const bad = run();
  assert.ifError(bad.error);
  assert.equal(bad.status, 1);
  await writeFile(paths[1], JSON.stringify({ ...value, 'cryptobridge-runtime-research': { ...digest, version: '0.0.0' } }));
  const wrongVersion = run();
  assert.ifError(wrongVersion.error);
  assert.equal(wrongVersion.status, 1);
  await rm(paths[1]);
  const missing = run();
  assert.ifError(missing.error);
  assert.equal(missing.status, 1);
});

test('preview digest collection accepts npm array and name-keyed pack metadata but rejects bad integrity', async t => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-pack-metadata-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const script = fileURLToPath(new URL('../scripts/preview-digests.js', import.meta.url));
  const toolkit = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  const entries = [
    ['cryptobridge-research', toolkit.version, 'pack.json'],
    ['cryptobridge-runtime-research', runtimeVersion, 'runtime-pack.json']
  ];
  const records = [];
  for (const [name, version, metadata] of entries) {
    const filename = name + '-' + version + '.tgz';
    const bytes = Buffer.from(name);
    const integrity = 'sha512-' + createHash('sha512').update(bytes).digest('base64');
    const record = { name, version, filename, integrity };
    await writeFile(join(root, filename), bytes);
    await writeFile(join(root, metadata), JSON.stringify([record]));
    records.push(record);
  }
  const run = () => spawnSync(process.execPath, [script, root], { encoding: 'utf8', timeout: 10000 });
  const legacy = run();
  assert.ifError(legacy.error);
  assert.equal(legacy.status, 0, legacy.stderr);
  for (const [index, [name, , metadata]] of entries.entries()) {
    await writeFile(join(root, metadata), JSON.stringify({ [name]: records[index] }));
  }
  const modern = run();
  assert.ifError(modern.error);
  assert.equal(modern.status, 0, modern.stderr);
  assert.deepEqual(JSON.parse(modern.stdout), JSON.parse(legacy.stdout));
  const record = records[0];
  await writeFile(join(root, 'pack.json'), JSON.stringify({ [record.name]: { ...record, integrity: 'sha512-invalid' } }));
  assert.equal(run().status, 1);
});
