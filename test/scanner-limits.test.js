import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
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

test('bounds directory enumeration and never sorts an incomplete listing', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-enumeration-limit-'));
  try {
    await mkdir(join(root, 'z'));
    await writeFile(join(root, 'a.js'), "require('node:crypto').createHash('md5');");
    await writeFile(join(root, 'z', 'a.js'), "require('node:crypto').createHash('sha1');");
    await writeFile(join(root, 'z', 'b.js'), "require('node:crypto').createHash('sha256');");
    const partial = await scan(root, { maxEnumeratedEntries: 3 });
    assert.equal(partial.coverage.entriesEnumerated, 3);
    assert.equal(partial.coverage.entriesVisited, 2);
    assert.equal(partial.coverage.enumerationLimitReached, true);
    assert.equal(partial.coverage.truncated, true);
    assert.deepEqual(partial.skipped, ['z']);
    assert.deepEqual(partial.operations.map(item => item.algorithm), ['MD5']);
    const rootPartial = await scan(root, { maxEnumeratedEntries: 1 });
    assert.equal(rootPartial.coverage.entriesEnumerated, 1);
    assert.equal(rootPartial.coverage.entriesVisited, 0);
    assert.deepEqual(rootPartial.skipped, ['.']);
    assert.deepEqual(rootPartial.operations, []);
    const exact = await scan(root, { maxEnumeratedEntries: 4 });
    assert.equal(exact.coverage.entriesEnumerated, 4);
    assert.equal(exact.coverage.enumerationLimitReached, false);
    assert.equal(exact.coverage.truncated, false);
    assert.deepEqual(exact.operations.map(item => item.algorithm), ['MD5', 'SHA-1', 'SHA-256']);
    for (const maxEnumeratedEntries of [0, -1, 1.5, 50001, NaN, '2']) {
      await assert.rejects(scan(root, { maxEnumeratedEntries }), /maxEnumeratedEntries/);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('explicit standalone operation limit preserves default and per-file limits', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-operation-budget-'));
  try {
    const source = "import { createHash } from 'node:crypto';\n" +
      "createHash('sha256');\n".repeat(1700);
    for (let i = 0; i < 6; i++) await writeFile(join(root, 'f' + i + '.mjs'), source);
    const baseline = await scan(root);
    assert.equal(baseline.operations.length, 10000);
    assert.equal(baseline.coverage.truncated, true);
    const expanded = await scan(root, { maxOperations: 10200 });
    assert.equal(expanded.operations.length, 10200);
    assert.deepEqual(expanded.semanticSkipped, []);
    assert.ok(expanded.operations.every(item => item.algorithm === 'SHA-256'));
    assert.equal(expanded.findings.length, baseline.findings.length);
    assert.deepEqual(expanded.lexicalSkipped, baseline.lexicalSkipped);
    const limited = await scan(root, { maxOperations: 1 });
    assert.equal(limited.operations.length, 1);
    assert.ok(limited.semanticSkipped.every(item => item.reason === 'operation-limit'));
    for (const maxOperations of [0, -1, 1.5, 50001, NaN, '2']) {
      await assert.rejects(scan(root, { maxOperations }), /maxOperations/);
    }
    await writeFile(join(root, 'a.mjs'), source + "createHash('sha256');\n".repeat(401));
    const perFile = await scan(root, { maxOperations: 50000 });
    assert.equal(perFile.operations.filter(item => item.file === 'a.mjs').length, 2000);
    assert.ok(perFile.semanticSkipped.some(item => item.file === 'a.mjs' && item.reason === 'operation-limit'));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
