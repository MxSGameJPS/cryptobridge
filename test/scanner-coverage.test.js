import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { scan } from '../packages/scanner/index.js';
import { migrationWorklist } from '../packages/migration/evidence.js';
import { toCbom } from '../packages/reports/cbom.js';

async function fixture(files, run) {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-coverage-'));
  try {
    for (const [file, source] of Object.entries(files)) {
      const path = join(root, file);
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, source);
    }
    await run(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test('review CB-06 scans mts, cts and nested dist/coverage source files', async () => {
  await fixture({
    'hash.mts': "import { createHash } from 'node:crypto'; import { name } from './config.mts'; createHash(name);",
    'config.mts': "export const name = 'sha256';",
    'legacy.cts': "const c = require('node:crypto'); c.createHash('md5');",
    'src/dist/a.mjs': "import { createHash } from 'node:crypto'; createHash('md5');",
    'lib/coverage/b.mjs': "import { createHash } from 'node:crypto'; createHash('sha1');",
    'dist/ignored.js': "require('crypto').createHash('md5');",
    'src/node_modules/x/index.js': "require('crypto').createHash('md5');"
  }, async root => {
    const result = await scan(root);
    assert.equal(result.coverage.filesParsed, 5);
    assert.deepEqual(result.operations.map(item => [item.file, item.algorithm]), [
      ['hash.mts', 'SHA-256'], ['legacy.cts', 'MD5'], ['lib/coverage/b.mjs', 'SHA-1'], ['src/dist/a.mjs', 'MD5']
    ]);
    assert.deepEqual(result.scopeExclusions, [
      { path: 'dist', reason: 'generated-directory' },
      { path: 'src/node_modules', reason: 'infrastructure' }
    ]);
  });
});

test('review CB-06 reports unsupported markup and configuration without inventing semantic evidence', async () => {
  await fixture({
    'App.vue': "<script>const x = 'MD5';</script>",
    'app.svelte': "<script>const x = 'SHA1';</script>",
    'app.astro': "---\nconst x = 'RSA';\n---",
    'index.html': "<script>const x = 'MD5';</script>",
    'settings.yaml': 'algorithm: SHA-1',
    'settings.json': '{"algorithm":"MD5"}',
    'notes.txt': 'MD5'
  }, async root => {
    const result = await scan(root);
    assert.equal(result.coverage.unsupportedSources, 4);
    assert.equal(result.coverage.configurationFiles, 2);
    assert.equal(result.coverage.otherFiles, 1);
    assert.equal(result.coverage.filesParsed, 0);
    assert.equal(result.unsupportedFiles.length, 6);
    assert.equal(result.findings.length, 6);
    assert.ok(result.findings.every(item => item.context === 'unknown'));
    assert.deepEqual(result.operations, []);
    const report = { schemaVersion: '1.1', ...result, inventory: { warnings: [] } };
    assert.equal(toCbom(report).properties.find(item => item.name === 'cryptobridge:coverage').value,
      'partial: excluded or unsupported sources');
    assert.equal(migrationWorklist(report).incomplete, true);
  });
});

test('review CB-06 supports explicit literal exclusions and optional test-source filtering', async () => {
  await fixture({
    'src/main.js': "const name = 'MD5';",
    'src/skip.js': "const name = 'MD5';",
    'test/sample.js': "const name = 'MD5';",
    'src/main.test.js': "const name = 'MD5';"
  }, async root => {
    const result = await scan(root, { exclude: ['src/skip.js'], includeTests: false });
    assert.deepEqual(result.findings.map(item => item.file), ['src/main.js']);
    assert.deepEqual(result.scopeExclusions, [
      { path: 'src/main.test.js', reason: 'test-source' },
      { path: 'src/skip.js', reason: 'explicit' },
      { path: 'test/sample.js', reason: 'test-source' }
    ]);
    for (const invalid of ['../outside', '/absolute', 'src/*', 'src\\skip.js']) {
      await assert.rejects(scan(root, { exclude: [invalid] }), /root-relative/);
    }
    assert.equal((await scan(root)).findings.length, 4);
  });
});

test('review CB-07 counts repeated same-line matches and distinguishes lexical contexts', async () => {
  await fixture({
    'main.js': "// MD5 then MD5 again and SHA1\nconst RSA = 'RSA public key'; /* MD5 */\nconst label = 'md5sum sha1sum';",
    'types.d.ts': 'export type RSA = string;',
    'test/sample.js': "const label = 'MD5';"
  }, async root => {
    const result = await scan(root);
    const main = result.findings.filter(item => item.file === 'main.js');
    assert.deepEqual(main.filter(item => item.line === 1).map(item => [item.algorithm, item.column, item.context])
      .sort((a,b) => a[1]-b[1]), [['MD5',4,'comment'], ['MD5',13,'comment'], ['SHA-1',27,'comment']]);
    const second = main.filter(item => item.line === 2).map(item => [item.algorithm, item.context]).sort();
    assert.deepEqual(second, [['MD5','comment'], ['RSA','identifier'], ['RSA','string']]);
    assert.deepEqual(main.filter(item => item.line === 3).map(item => item.algorithm).sort(), ['MD5','SHA-1']);
    assert.equal(result.findings.find(item => item.file === 'types.d.ts').fileRole, 'declaration');
    assert.equal(result.findings.find(item => item.file === 'test/sample.js').fileRole, 'test');
    assert.ok(result.findings.every(item => !Object.hasOwn(item, 'offset')));
    const worklist = migrationWorklist(result);
    assert.ok(worklist.lexicalContexts.some(item => item.algorithm === 'MD5' && item.context === 'comment' && item.count === 3));
  });
});
