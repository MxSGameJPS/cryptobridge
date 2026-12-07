import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scan } from '../packages/scanner/index.js';
import { createSourceResolver, analyzeSource } from '../packages/scanner/semantic.js';

test('review CB-08 reuses literal exports after AST eviction without losing provenance', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-cross-import-'));
  try {
    const count = 40;
    for (let i = 0; i < count; i++) {
      let source = "import { createHash } from 'node:crypto';\nexport const name = 'sha256';\n";
      for (let j = 1; j <= 24; j++) {
        const target = (i + j) % count;
        source += 'import { name as k' + j + " } from './m" + target + ".mjs';\ncreateHash(k" + j + ');\n';
      }
      await writeFile(join(root, 'm' + i + '.mjs'), source);
    }
    const report = await scan(root);
    assert.equal(report.coverage.truncated, false);
    assert.equal(report.operations.length, 960);
    assert.ok(report.operations.every(item => item.algorithm === 'SHA-256' &&
      item.valueSources?.length === 1 && item.valueSources[0] !== item.file));
    const stats = report.coverage.resolver;
    assert.equal(stats.literalEntries, count);
    assert.ok(stats.literalHits >= 900);
    assert.ok(stats.contextsBuilt <= count * 2);
    assert.ok(stats.peakCachedContexts <= 16);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('memoization does not collapse helpers, dynamic values or snapshot boundaries', () => {
  const source = "import { createHash } from 'node:crypto'; import { name, dynamic, helper } from './config.mjs'; createHash(name); createHash(dynamic); createHash(helper('256'));";
  const config = "export const name = 'sha256'; export const dynamic = process.env.ALG; export const helper = suffix => 'sha' + suffix;";
  const files = new Map([['a.mjs', source], ['config.mjs', config]]);
  const lookup = createSourceResolver(files);
  for (let i = 0; i < 2; i++) {
    const result = analyzeSource('a.mjs', source, lookup);
    assert.deepEqual(result.operations.map(item => item.algorithm), ['SHA-256', null, 'SHA-256']);
    assert.deepEqual(result.operations[0].valueSources, ['config.mjs']);
  }
  assert.equal(lookup.statistics().literalEntries, 1);
  assert.ok(lookup.statistics().literalHits >= 1);
  const separate = createSourceResolver(new Map([['a.mjs', source], ['config.mjs', config.replace("'sha256'", "'sha512'")]]));
  assert.equal(analyzeSource('a.mjs', source, separate).operations[0].algorithm, 'SHA-512');
});

test('review CB-08 marks timed-out semantic analysis as incomplete', () => {
  const source = "import { createHash } from 'node:crypto'; createHash('md5');";
  const lookup = createSourceResolver(new Map([['a.mjs', source]]), () => true);
  assert.deepEqual(analyzeSource('a.mjs', source, lookup), { operations: [], status: 'time-limit' });
});

test('review CB-08 validates scan deadline and reports exhausted coverage', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-deadline-'));
  try {
    for (const value of [0, -1, 1.5, 120001, Infinity]) {
      await assert.rejects(scan(root, { maxDurationMs: value }), /maxDurationMs/);
    }
    await writeFile(join(root, 'large.js'), '// '.concat('y'.repeat(1000000)));
    const report = await scan(root, { maxDurationMs: 1 });
    assert.equal(report.coverage.timeLimitReached, true);
    assert.equal(report.coverage.truncated, true);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
