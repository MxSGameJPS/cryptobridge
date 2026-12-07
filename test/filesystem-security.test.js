import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rename, symlink, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { openScope, verifyDirectory, readSource } from '../packages/core/read-source.js';
import { scan } from '../packages/scanner/index.js';
import { inventory } from '../packages/inventory/index.js';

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
