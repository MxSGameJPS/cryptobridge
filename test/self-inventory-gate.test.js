import { test } from 'node:test';
import assert from 'node:assert/strict';
import { escapeCoverage, evidenceCoverage } from '../scripts/self-inventory-gate.js';

function fixture() {
  return {
    schemaVersion: '1.1', operations: [{}], findings: [], skipped: [], lexicalSkipped: [],
    scopeExclusions: [{ path: 'reviews', reason: 'explicit' }], unsupportedFiles: [], inventory: { warnings: [] },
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

const bridge = { file: 'packages/bridge/webcrypto.js', reason: 'crypto-binding-escape' };

test('self-inventory project part allows only the evidence exclusion and no unanalyzed library', () => {
  const report = fixture();
  const infrastructure = { path: 'node_modules', reason: 'infrastructure' };
  assert.deepEqual(escapeCoverage({ ...report, scopeExclusions: [infrastructure, ...report.scopeExclusions] }), [bridge.file]);
  for (const change of [
    { scopeExclusions: [] },
    { scopeExclusions: [{ path: 'packages', reason: 'explicit' }] },
    { scopeExclusions: [...report.scopeExclusions, { path: 'test', reason: 'explicit' }] },
    { semanticSkipped: [bridge, { file: 'other.js', reason: 'crypto-library-unsupported', libraries: ['argon2'] }] },
    { semanticSkipped: [{ ...bridge, libraries: ['argon2'] }] },
    { inventory: { warnings: ['No root package.json'] } }
  ]) assert.throws(() => escapeCoverage({ ...report, ...change }));
});

function evidenceFixture() {
  return {
    ...fixture(), operations: [], scopeExclusions: [], inventory: { warnings: ['No root package.json'] },
    semanticSkipped: [
      { file: 'b.js', reason: 'crypto-library-unsupported', libraries: ['argon2'] },
      { file: 'a.js', reason: 'crypto-binding-escape', libraries: ['web-push'] },
      { file: 'c.js', reason: 'crypto-acquisition-unresolved' }
    ]
  };
}

test('self-inventory evidence part accepts known markers and the missing root manifest only', () => {
  const report = evidenceFixture();
  assert.deepEqual(evidenceCoverage(report), ['a.js', 'b.js', 'c.js']);
  assert.deepEqual(evidenceCoverage({ ...report, inventory: { warnings: [] } }), ['a.js', 'b.js', 'c.js']);
  for (const change of [
    { schemaVersion: '1.0' },
    { findings: undefined },
    { inventory: undefined },
    { coverage: { truncated: true } },
    { coverage: undefined },
    { coverage: { truncated: false, resolver: { publicSpkiScanLimitHits: 1 } } },
    { semanticSkipped: [...report.semanticSkipped, { file: 'd.js', reason: 'analysis-error' }] },
    { semanticSkipped: [...report.semanticSkipped, { file: '', reason: 'crypto-binding-escape' }] },
    { semanticSkipped: [...report.semanticSkipped, report.semanticSkipped[0]] },
    { skipped: ['d.js'] },
    { lexicalSkipped: [{ file: 'd.js', reason: 'finding-limit' }] },
    { inventory: { warnings: ['No root package.json', 'unexpected inventory failure'] } },
    { inventory: { warnings: [], incomplete: true } },
    { scopeExclusions: [{ path: 'd', reason: 'explicit' }] }
  ]) assert.throws(() => evidenceCoverage({ ...report, ...change }));
});


test('self-inventory gate accepts only located, classified native coverage warnings', () => {
  const report = fixture();
  const call = { library: 'node:crypto', method: 'timingSafeEqual', line: 37, column: 71 };
  const warning = { file: 'packages/providers/index.js', reason: 'crypto-native-unsupported', nativeCalls: [call] };
  const withWarning = item => ({ ...report, semanticSkipped: [...report.semanticSkipped, item] });
  assert.deepEqual(escapeCoverage(withWarning(warning)), [bridge.file, warning.file]);
  for (const item of [
    { ...warning, nativeCalls: undefined }, { ...warning, nativeCalls: [] },
    { ...warning, nativeCalls: [{ ...call, method: 'getHashes' }] },
    { ...warning, nativeCalls: [{ ...call, library: 'untrusted' }] },
    { ...warning, nativeCalls: [{ ...call, line: 0 }] },
    { ...warning, nativeCallLimitReached: true },
    { ...warning, suspectedTerms: ['crypto'] }
  ]) assert.throws(() => escapeCoverage(withWarning(item)));
});
