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
