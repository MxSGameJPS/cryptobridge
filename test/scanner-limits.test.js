import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scan } from '../packages/scanner/index.js';

test('bounds lexical findings per file and across the snapshot', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-lexical-limit-'));
  try {
    for (let i = 0; i < 6; i++) {
      await writeFile(join(root, 'file-' + i + '.js'), '// MD5\n'.repeat(2100));
    }
    const report = await scan(root);
    assert.equal(report.findings.length, 10000);
    assert.equal(report.lexicalSkipped.length, 6);
    assert.equal(report.coverage.truncated, true);
    assert.equal(report.coverage.filesRead, 6);
    assert.equal(report.coverage.filesParsed, 6);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('bounds semantic operations without losing the retained evidence', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-operation-limit-'));
  try {
    await writeFile(join(root, 'a.js'), "import { createHash } from 'node:crypto';\n" +
      "createHash('sha256');\n".repeat(2100));
    const report = await scan(root);
    assert.equal(report.operations.length, 2000);
    assert.ok(report.operations.every(item => item.algorithm === 'SHA-256'));
    assert.equal(report.coverage.truncated, true);
    assert.deepEqual(report.semanticSkipped, [{ file: 'a.js', reason: 'operation-limit' }]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('reports the entry ceiling only when an entry is omitted and retains prior evidence', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-entry-limit-'));
  try {
    await writeFile(join(root, 'a.js'), "require('node:crypto').createHash('md5');");
    await writeFile(join(root, 'b.txt'), 'not source');
    await writeFile(join(root, 'c.js'), "require('node:crypto').createHash('sha1');");
    const partial = await scan(root, { maxEntries: 2 });
    assert.equal(partial.coverage.entriesVisited, 2);
    assert.equal(partial.coverage.entryLimitReached, true);
    assert.equal(partial.coverage.truncated, true);
    assert.deepEqual(partial.skipped, ['.']);
    assert.deepEqual(partial.operations.map(item => item.algorithm), ['MD5']);
    const complete = await scan(root, { maxEntries: 3 });
    assert.equal(complete.coverage.entriesVisited, 3);
    assert.equal(complete.coverage.entryLimitReached, false);
    assert.equal(complete.coverage.truncated, false);
    assert.deepEqual(complete.operations.map(item => item.algorithm), ['MD5', 'SHA-1']);
    for (const maxEntries of [0, -1, 1.5, 50001, NaN, '2']) {
      await assert.rejects(scan(root, { maxEntries }), /maxEntries/);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
