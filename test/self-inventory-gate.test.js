import { test } from 'node:test';
import assert from 'node:assert/strict';
import { escapeCoverage } from '../scripts/self-inventory-gate.js';

function fixture() {
  return {
    schemaVersion: '1.1', operations: [{}], findings: [], skipped: [], lexicalSkipped: [],
    scopeExclusions: [], unsupportedFiles: [], inventory: { warnings: [] },
    coverage: { truncated: false },
    semanticSkipped: [{ file: 'packages/bridge/webcrypto.js', reason: 'crypto-binding-escape' }]
  };
}

test('self-inventory CI gate requires explicit escape-only incompleteness', () => {
  const report = fixture();
  assert.deepEqual(escapeCoverage(report), ['packages/bridge/webcrypto.js']);
  assert.equal(report.semanticSkipped.length, 1);
  const acquisition = { file: 'other.js', reason: 'crypto-acquisition-unresolved' };
  assert.deepEqual(escapeCoverage({ ...report, semanticSkipped: [...report.semanticSkipped, acquisition] }),
    ['other.js', 'packages/bridge/webcrypto.js']);
  for (const change of [
    { semanticSkipped: [] },
    { semanticSkipped: [{ file: 'other.js', reason: 'crypto-binding-escape' }] },
    { semanticSkipped: [...report.semanticSkipped, { file: 'other.js', reason: 'analysis-error' }] },
    { semanticSkipped: [...report.semanticSkipped, ...report.semanticSkipped] },
    { coverage: { truncated: true } },
    { coverage: { truncated: false, resolver: { publicSpkiContextLimitHits: 1 } } },
    { skipped: ['other.js'] },
    { lexicalSkipped: [{ file: 'other.js', reason: 'finding-limit' }] },
    { inventory: { warnings: ['unexpected inventory failure'] } },
    { operations: [] }
  ]) assert.throws(() => escapeCoverage({ ...report, ...change }));
});
