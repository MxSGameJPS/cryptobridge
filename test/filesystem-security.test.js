import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rename, symlink, rm, open } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { openScope, verifyDirectory, readSource, readConsistentBytes } from '../packages/core/read-source.js';
import { scan } from '../packages/scanner/index.js';
import { inventory } from '../packages/inventory/index.js';
import { sourceDigest, directoryStamp, revalidateSources } from '../packages/scanner/source-integrity.js';

async function fixture(run) {
  const temp = await mkdtemp(join(tmpdir(), 'cryptobridge-private-root-'));
  try {
    const root = join(temp, 'workspace');
    await mkdir(root);
    await run(root, temp);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}

test('review CB-13 reads regular files with bounded bytes and rejects out-of-scope paths', async () => {
  await fixture(async (root, temp) => {
    const scope = await openScope(root);
    const file = join(scope.path, 'a.js');
    await writeFile(file, 'abc');
    assert.equal(await readSource(file, 3, scope), 'abc');
    assert.equal(await readSource(file, 1024), 'abc');
    await assert.rejects(readSource(file, 2, scope), /size limit/);
    await assert.rejects(readSource(file, -1, scope), /byte limit/);
    await assert.rejects(readSource(join(temp, 'outside.js'), 1024, scope), /outside analysis scope/);
    await assert.rejects(readSource(scope.path, 1024, scope));
    await writeFile(file, '');
    assert.equal(await readSource(file, 0, scope), '');
  });
});

test('review CB-13 rejects a replaced analysis root even if its path still exists', async () => {
  await fixture(async (root, temp) => {
    const scope = await openScope(root);
    await rename(root, join(temp, 'original'));
    await mkdir(root);
    await writeFile(join(root, 'new.js'), 'private replacement');
    await assert.rejects(verifyDirectory(scope, scope.path), /Analysis root changed/);
    await assert.rejects(readSource(join(scope.path, 'new.js'), 1024, scope), /Analysis root changed/);
  });
});

test('review CB-13 rejects directory junctions and symlink roots', async t => {
  await fixture(async (root, temp) => {
    const outside = join(temp, 'outside');
    await mkdir(outside);
    await writeFile(join(outside, 'secret.js'), "require('crypto').createHash('md5');");
    await writeFile(join(outside, 'package.json'), JSON.stringify({ dependencies: { jose: '1' } }));
    try {
      await symlink(outside, join(root, 'escape'), 'junction');
    } catch (error) {
      if (['EPERM', 'EACCES', 'ENOSYS'].includes(error.code)) { t.skip('directory symlink creation unavailable'); return; }
      throw error;
    }
    const scope = await openScope(root);
    await assert.rejects(readSource(join(scope.path, 'escape', 'secret.js'), 1024, scope));
    await assert.rejects(openScope(join(root, 'escape')));
    await assert.rejects(scan(join(root, 'escape')));
    await assert.rejects(inventory(join(root, 'escape')));
    const report = await scan(root);
    assert.equal(report.operations.length, 0);
    assert.ok(report.scopeExclusions.some(item => item.path === 'escape' && item.reason === 'symbolic-link'));
  });
});

test('review CB-13 rejects a symbolic file even when its target is a regular file', async t => {
  await fixture(async (root, temp) => {
    const file = join(temp, 'secret.js');
    const link = join(root, 'link.js');
    await writeFile(file, "require('crypto').createHash('md5');");
    try {
      await symlink(file, link, 'file');
    } catch (error) {
      if (['EPERM', 'EACCES', 'ENOSYS'].includes(error.code)) { t.skip('file symlink creation unavailable'); return; }
      throw error;
    }
    await assert.rejects(readSource(link, 1024), /regular file/);
    const report = await scan(root);
    assert.equal(report.operations.length, 0);
    assert.equal(report.coverage.symbolicLinks, 1);
  });
});

test('review G-11 CLI errors never echo filesystem paths or malformed JSON input', async () => {
  await fixture(async root => {
    const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
    const policy = join(root, 'policy.json');
    const missing = join(root, 'private-missing-directory');
    const secret = 'private-json-payload-marker';
    function run(...args) {
      const result = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
      assert.ifError(result.error);
      assert.ok(!result.stderr.includes(root));
      assert.ok(!result.stderr.includes('private-missing-directory'));
      assert.ok(!result.stderr.includes(secret));
      assert.equal(result.stdout, '');
      return result;
    }
    await writeFile(policy, '{"version":"fixture","statuses":{}}');
    const absent = run('check', missing, '--policy', policy);
    assert.equal(absent.status, 3);
    assert.match(absent.stderr, /source analysis failed \(ENOENT\)/);
    await writeFile(policy, secret);
    const badPolicy = run('check', root, '--policy', policy);
    assert.equal(badPolicy.status, 3);
    assert.match(badPolicy.stderr, /policy input failed/);
    const badReport = run('cbom', policy);
    assert.equal(badReport.status, 2);
    assert.match(badReport.stderr, /report input failed/);
    assert.equal(run('diff', missing, policy).status, 2);
  });
});

function positionalReader(first, second, chunkSize = 2) {
  let pass = -1;
  return {
    async read(buffer, offset, length, position) {
      if (position === 0) pass++;
      const source = pass === 0 ? first : second;
      const count = Math.max(0, Math.min(length, chunkSize, source.length - position));
      if (count) source.copy(buffer, offset, position, position + count);
      return { bytesRead: count };
    }
  };
}

test('consistent source reads accept identical bytes including short reads and empty files', async () => {
  const data = Buffer.from([0, 255, 13, 10, 42, 9]);
  assert.deepEqual(await readConsistentBytes(positionalReader(data, data), data.length), data);
  assert.deepEqual(await readConsistentBytes(positionalReader(Buffer.alloc(0), Buffer.alloc(0)), 0), Buffer.alloc(0));
});

test('consistent source reads reject same-size changes, truncation and growth even without metadata evidence', async () => {
  const first = Buffer.from('abcdef');
  for (const second of [Buffer.from('abcdeg'), Buffer.from('abc'), Buffer.from('abcdefg')]) {
    await assert.rejects(readConsistentBytes(positionalReader(first, second), first.length), /File changed during reading/);
  }
  await assert.rejects(readConsistentBytes(positionalReader(Buffer.alloc(0), Buffer.from('x')), 0), /File changed during reading/);
  await assert.rejects(readConsistentBytes(positionalReader(first, first), first.length - 1), /File changed during reading/);
});

test('consistent source reads detect real file mutations across the scratch buffer boundary', async () => {
  await fixture(async root => {
    const file = join(root, 'large.js');
    const size = 128 * 1024 + 17;
    const original = Buffer.alloc(size, 65);
    for (const mode of ['overwrite', 'truncate', 'grow']) {
      await writeFile(file, original);
      const reader = await open(file, 'r');
      const writer = await open(file, 'r+');
      let passes = 0;
      try {
        const controlled = {
          async read(buffer, offset, length, position) {
            if (position === 0 && ++passes === 2) {
              if (mode === 'overwrite') await writer.write(Buffer.from('B'), 0, 1, 64 * 1024 + 1);
              if (mode === 'truncate') await writer.truncate(size - 1);
              if (mode === 'grow') await writer.write(Buffer.from('B'), 0, 1, size);
            }
            return reader.read(buffer, offset, length, position);
          }
        };
        await assert.rejects(readConsistentBytes(controlled, size), /File changed during reading/);
        assert.equal(passes, 2);
      } finally {
        await Promise.all([reader.close(), writer.close()]);
      }
    }
    await writeFile(file, original);
    const reader = await open(file, 'r');
    try {
      assert.deepEqual(await readConsistentBytes(reader, size), original);
    } finally {
      await reader.close();
    }
  });
});

test('source revalidation rejects changed or missing text and an exhausted budget', async () => {
  await fixture(async root => {
    const scope = await openScope(root);
    const file = join(scope.path, 'source.js');
    await writeFile(file, 'const value = 1;');
    const sources = new Map([[file, { digest: sourceDigest(await readSource(file, 1024, scope)), limit: 1024 }]]);
    const directories = new Map();
    const validate = expired => revalidateSources(scope, sources, directories, expired, false);
    assert.deepEqual(await validate(() => false), []);
    assert.deepEqual(await validate(() => true), [file]);
    await writeFile(file, 'const value = 2;');
    assert.deepEqual(await validate(() => false), [file]);
    await writeFile(file, '');
    assert.deepEqual(await validate(() => false), [file]);
    await rm(file);
    assert.deepEqual(await validate(() => false), [file]);
  });
});

test('directory revalidation rejects replacement even when the name is unchanged', async () => {
  await fixture(async root => {
    const scope = await openScope(root);
    const child = join(scope.path, 'child');
    await mkdir(child);
    const directories = new Map([[child, await directoryStamp(scope, child)]]);
    const validate = () => revalidateSources(scope, new Map(), directories, () => false, false);
    assert.deepEqual(await validate(), []);
    await rename(child, join(scope.path, 'old-child'));
    await mkdir(child);
    assert.deepEqual(await validate(), [child]);
  });
});

test('stable source revalidation preserves a complete scan and policy evidence', async () => {
  await fixture(async root => {
    await writeFile(join(root, 'source.js'), "require('node:crypto').createHash('md5');");
    const report = await scan(root);
    assert.deepEqual(report.skipped, []);
    assert.equal(report.coverage.truncated, false);
    assert.ok(report.operations.some(item => item.algorithm === 'MD5'));
  });
});
