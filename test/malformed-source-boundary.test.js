import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { scan } from '../packages/scanner/index.js';
import { migrationWorklist } from '../packages/migration/evidence.js';
import { toCbom } from '../packages/reports/cbom.js';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const policy = fileURLToPath(new URL('../policies/example.json', import.meta.url));

async function fixture(run) {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-malformed-'));
  try {
    await writeFile(join(root, 'package.json'), JSON.stringify({ name: 'fixture', version: '1.0.0', type: 'module' }));
    await writeFile(join(root, 'broken.mjs'), "import { createHash } from 'node:crypto';\ncreateHash('md5');\nconst = ;");
    await writeFile(join(root, 'config.mjs'), "export const name = 'sha1';\nconst broken = ;");
    await writeFile(join(root, 'app.mjs'), "import { createHash } from 'node:crypto';\nimport { name } from './config.mjs';\ncreateHash(name);");
    await run(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test('OK-28 malformed sources retain lexical evidence but cannot supply semantic operations or imported constants', async () => {
  await fixture(async root => {
    const result = await scan(root);
    assert.deepEqual(result.semanticSkipped, [
      { file: 'broken.mjs', reason: 'parse-error' },
      { file: 'config.mjs', reason: 'parse-error' }
    ]);
    assert.equal(result.coverage.filesParsed, 1);
    assert.deepEqual(result.operations.map(item => [item.file, item.method, item.algorithm]), [
      ['app.mjs', 'createHash', null]
    ]);
    assert.deepEqual(result.findings.filter(item => item.file.endsWith('.mjs')).map(item =>
      [item.file, item.line, item.algorithm, item.confidence]), [
      ['broken.mjs', 2, 'MD5', 'lexical'],
      ['config.mjs', 1, 'SHA-1', 'lexical']
    ]);
    const report = { schemaVersion: '1.1', ...result, inventory: { warnings: [] } };
    assert.equal(migrationWorklist(report).analysisIncomplete, true);
    assert.equal(toCbom(report).properties.find(item => item.name === 'cryptobridge:coverage').value,
      'incomplete or unknown');
  });
});

function check(root, mode, expectedCode) {
  const result = spawnSync(process.execPath, [cli, 'check', root, '--policy', policy, mode], {
    encoding: 'utf8', timeout: 30000, maxBuffer: 4 * 1024 * 1024
  });
  assert.ifError(result.error);
  assert.equal(result.status, expectedCode, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.check.incomplete, true);
  assert.equal(report.semanticSkipped.filter(item => item.reason === 'parse-error').length, 2);
  return report;
}

test('OK-28 Guardian preserves parse uncertainty in both modes and prioritizes an independently confirmed block', async () => {
  await fixture(async root => {
    for (const mode of ['--strict', '--investigative']) {
      const report = check(root, mode, 2);
      assert.equal(report.check.outcome, 'inconclusive');
      assert.equal(report.blockedOperations.length, 0);
      assert.ok(report.check.lexicalOnlyFamilies.includes('MD5'));
      assert.ok(report.check.lexicalOnlyFamilies.includes('SHA-1'));
    }
    await writeFile(join(root, 'valid.mjs'), "import { createHash } from 'node:crypto';\ncreateHash('md5');");
    for (const mode of ['--strict', '--investigative']) {
      const report = check(root, mode, 1);
      assert.equal(report.check.outcome, 'blocked');
      assert.deepEqual(report.blockedOperations.map(item => [item.file, item.algorithm]), [['valid.mjs', 'MD5']]);
    }
  });
});
