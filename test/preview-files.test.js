import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { archiveMembers, verifyPreviewFiles } from '../scripts/preview-files.js';

test('preview archive member validation rejects traversal, duplicate and ambiguous entries', () => {
  assert.deepEqual(archiveMembers('package/z\npackage/a\n'), ['package/a', 'package/z']);
  for (const text of ['package/../a\n', '/package/a\n', 'package/a\npackage/a\n',
    'package/a\\b\n', 'package/a//b\n', 'package/a\nother/b\n', 'package/a\n\n']) {
    assert.throws(() => archiveMembers(text));
  }
});

test('preview archive listings accept Windows CRLF without relaxing path checks', () => {
  assert.deepEqual(archiveMembers('package/z\r\npackage/a\r\n', true), ['package/a', 'package/z']);
  assert.deepEqual(archiveMembers('package/a\n', true), ['package/a']);
  assert.throws(() => archiveMembers('package/a\r\n'));
  for (const listing of ['package/a\r\npackage/b\n', 'package/a\npackage/b\r\n',
    'package/a\n\r\n', 'package/a\r\r\n', 'package/a\rb\r\n', 'package/a\r\n\r\n',
    'package/a\r\npackage/a\r\n', 'package/../a\r\n', 'package/a\\b\r\n',
    '/package/a\r\n', 'package/a//b\r\n', 'package/a\r']) {
    assert.throws(() => archiveMembers(listing, true), JSON.stringify(listing));
  }
});

test('preview file verification detects modified and unexpected installed content', async t => {
  const root = await mkdtemp(join(tmpdir(), 'cb-preview-files-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const source = join(root, 'package');
  const installed = join(root, 'installed');
  await mkdir(source);
  await mkdir(installed);
  for (const dir of [source, installed]) await writeFile(join(dir, 'LICENSE'), 'license text');
  const archive = join(root, 'preview.tgz');
  const archiveBytes = execFileSync('tar', ['-czf', '-', '-C', root, 'package/LICENSE']);
  await writeFile(archive, archiveBytes);
  const integrity = 'sha512-' + createHash('sha512').update(await readFile(archive)).digest('base64');
  const result = await verifyPreviewFiles(archive, installed, integrity);
  assert.equal(result.fileCount, 1);
  assert.equal(result.files[0].path, 'LICENSE');
  assert.equal(result.independentSignatureVerified, false);
  assert.equal(result.publicationAuthorized, false);
  await assert.rejects(verifyPreviewFiles(archive, installed, 'sha512-invalid'), /integrity mismatch/);
  await writeFile(join(installed, 'LICENSE'), 'modified');
  await assert.rejects(verifyPreviewFiles(archive, installed, integrity), /Installed bytes differ/);
  await writeFile(join(installed, 'LICENSE'), 'license text');
  await writeFile(join(installed, 'extra'), 'extra');
  await assert.rejects(verifyPreviewFiles(archive, installed, integrity), /Installed file set differs/);
});
