import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { classifyArtifact, inspectArtifacts } from '../scripts/check-repository-artifacts.js';

const oid = 'a'.repeat(40);
const classify = (path, bytes, overrides = {}) => classifyArtifact({ path, oid, mode: '100644', bytes: Buffer.from(bytes), ...overrides });

test('accepts reviewable UTF-8 source and scripts', () => {
  assert.equal(classify('source.js', 'const café = 1;'), 'text');
  assert.equal(classify('script.sh', '#!/bin/sh\necho ok\n', { mode: '100755' }), 'text');
});
test('rejects renamed binaries, invalid UTF-8 and NUL bytes', () => {
  for (const bytes of [[0x7f, 69, 76, 70], [77, 90, 65, 65], [0, 97, 115, 109], [255, 254], [65, 0, 66]]) assert.equal(classify('renamed.txt', bytes), 'unreviewed-binary');
});
test('rejects executable and archive extensions even with text contents', () => {
  for (const path of ['file.EXE', 'lib.so.2', 'archive.zip', 'new.pdf']) assert.equal(classify(path, 'text'), 'unreviewed-binary');
});
test('retains only exact historical identities at their recorded paths', () => {
  const path = 'reviews/codex-astra-evidence/repeticao.zip';
  const historical = '12fc27ae591229f4b19c24666cad2ca5053044b8';
  assert.equal(classify(path, [0], { oid: historical }), 'historical-evidence');
  assert.equal(classify(path, [0]), 'unreviewed-binary');
  assert.equal(classify('different.zip', [0], { oid: historical }), 'unreviewed-binary');
});
test('rejects symbolic entries and unresolved Git LFS pointers', () => {
  assert.equal(classify('link', 'target', { mode: '120000' }), 'unsupported-entry');
  assert.equal(classify('pointer.txt', 'version https://git-lfs.github.com/spec/v1\n'), 'external-object-pointer');
});
test('inspects committed objects rather than modified worktree files', () => {
  const root = mkdtempSync(join(tmpdir(), 'cb-artifacts-'));
  const git = (...args) => execFileSync('git', args, { cwd: root, stdio: 'pipe' });
  try {
    git('init', '-q');
    git('config', 'user.name', 'Fixture');
    git('config', 'user.email', 'fixture@example.invalid');
    git('config', 'commit.gpgsign', 'false');
    writeFileSync(join(root, 'source.txt'), 'safe text');
    writeFileSync(join(root, 'renamed.txt'), Buffer.from([0x7f, 69, 76, 70]));
    git('add', '.');
    git('commit', '-qm', 'synthetic fixture');
    writeFileSync(join(root, 'renamed.txt'), 'changed to text');
    const result = inspectArtifacts(root);
    assert.equal(result.entries, 2);
    assert.deepEqual(result.findings.map(item => item.path), ['renamed.txt']);
    assert.match(result.revision, /^[a-f0-9]{40,64}$/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
