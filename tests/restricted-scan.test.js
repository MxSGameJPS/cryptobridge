import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, link, rename, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openScope } from '../packages/core/read-source.js';
import { scan } from '../packages/scanner/index.js';
import { scanRestricted } from '../packages/scanner/scan.js';

async function fixture(t) {
  const parent = await mkdtemp(join(tmpdir(), 'cb-restricted-scan-'));
  t.after(() => rm(parent, { recursive: true, force: true }));
  const root = join(parent, 'project');
  await mkdir(root);
  return { parent, root, scope: await openScope(root) };
}

const source = "import { createHash } from 'node:crypto'; createHash('sha256');";

test('restricted scanning analyzes JS and TS but excludes tests, hidden paths, configuration and markup', async t => {
  const { root, scope } = await fixture(t);
  await writeFile(join(root, 'main.js'), source);
  await writeFile(join(root, 'other.ts'), source);
  await writeFile(join(root, 'main.test.js'), source);
  await writeFile(join(root, 'config.json'), '{"algorithm":"MD5"}');
  await writeFile(join(root, 'page.html'), '<script>' + source + '</script>');
  await mkdir(join(root, '.hidden'));
  await writeFile(join(root, '.hidden', 'private.js'), source);
  await mkdir(join(root, 'credentials'));
  await writeFile(join(root, 'credentials', 'private.js'), source);
  const result = await scanRestricted(scope);
  assert.deepEqual(result.operations.map(item => item.file).sort(), ['main.js', 'other.ts']);
  assert.equal(result.coverage.filesRead, 2);
  for (const path of ['config.json', 'page.html', '.hidden', 'credentials']) {
    assert.ok(result.scopeExclusions.some(item => item.path === path && item.reason === 'restricted-profile'));
  }
  assert.ok(result.scopeExclusions.some(item => item.path === 'main.test.js' && item.reason === 'test-source'));
  const normal = await scan(root);
  assert.ok(normal.operations.some(item => item.file === 'main.test.js'));
});

test('restricted scanning rejects hard links without changing the normal scanner contract', async t => {
  const { root, parent, scope } = await fixture(t);
  const external = join(parent, 'outside.js');
  await writeFile(external, source);
  await link(external, join(root, 'linked.js'));
  await writeFile(join(root, 'main.js'), source);
  const result = await scanRestricted(scope);
  assert.deepEqual(result.operations.map(item => item.file), ['main.js']);
  assert.ok(result.skipped.includes('linked.js'));
  assert.equal(result.coverage.filesRead, 1);
  assert.ok((await scan(root)).operations.some(item => item.file === 'linked.js'));
});

test('restricted scanning fails if the authorized root identity changes', async t => {
  const { parent, root, scope } = await fixture(t);
  await rename(root, join(parent, 'original'));
  await mkdir(root);
  await writeFile(join(root, 'main.js'), source);
  await assert.rejects(scanRestricted(scope), /root changed/);
});

test('restricted scanning bounds individual files and cumulative source bytes', async t => {
  const { root, scope } = await fixture(t);
  await writeFile(join(root, '00-large.js'), ' '.repeat(256 * 1024 + 1));
  for (let i = 0; i < 9; i++) {
    await writeFile(join(root, 'file-' + i + '.js'), '/*' + ' '.repeat(240 * 1024) + '*/\n' + source);
  }
  const result = await scanRestricted(scope);
  assert.ok(result.skipped.includes('00-large.js'));
  assert.ok(result.coverage.sourceBytes <= 2 * 1024 * 1024);
  assert.ok(result.coverage.filesRead <= 8);
  assert.ok(result.skipped.length >= 2);
});

test('restricted scanning bounds evidence per file and preserves truncation', async t => {
  const { root, scope } = await fixture(t);
  await writeFile(join(root, 'main.js'), 'const value = "SHA-256";\n'.repeat(1000));
  const result = await scanRestricted(scope);
  assert.ok(result.findings.length <= 512);
  assert.ok(result.coverage.truncated);
  assert.ok(result.lexicalSkipped.length > 0);
});
