import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizePolicyCheck } from '../packages/agents/policy-check.js';

const unavailable = { schemaVersion: '1.0', status: 'unavailable', approvalRequired: true, executionAuthorized: false };
const op = (algorithm, purpose = 'signature') => ({
  file: 'private.js', line: 1, column: 1, algorithm, purpose,
  library: 'node:crypto', method: 'sign', confidence: 'static-call'
});
const report = (operations = [], extra = {}) => ({
  schemaVersion: '1.1', policyVersion: '0.6.0', policyBaseVersion: '0.6.0', policySha256: null,
  findings: [], operations, coverage: { truncated: false }, unsupportedFiles: [], scopeExclusions: [],
  skipped: [], semanticSkipped: [], lexicalSkipped: [], inventory: { warnings: [] }, ...extra
});

test('policy projection recalculates definite blocks instead of trusting supplied assessments', () => {
  const value = summarizePolicyCheck(report([{ ...op('SHA-1'), status: 'verify-context' },
    { ...op('SHA-256', 'hash'), status: 'blocked' }], { check: { outcome: 'no-violation-detected' } }));
  assert.equal(value.status, 'available');
  assert.equal(value.outcome, 'blocked');
  assert.deepEqual(value.counts, { operations: 2, blocked: 1, possibleBlocked: 0, unresolved: 0, lexicalOnly: 0 });
  assert.equal(value.reportedPolicyMatches, true);
  assert.equal(value.executionAuthorized, false);
  for (const marker of ['private.js', 'SHA-1', 'SHA-256', 'node:crypto']) {
    assert.equal(JSON.stringify(value).includes(marker), false);
  }
});

test('policy projection retains possible blocks and does not trust wrapper exemptions', () => {
  const value = summarizePolicyCheck(report([{ ...op(null), possibleAlgorithms: ['SHA-1', 'SHA-256'],
    possibleAlgorithmStatuses: [], closedWrapperCaller: { file: 'private.js', line: 2, column: 1 } }]));
  assert.equal(value.outcome, 'inconclusive');
  assert.equal(value.counts.possibleBlocked, 1);
  assert.equal(value.counts.unresolved, 1);
});

test('registered report evidence cannot establish a clean source verdict', () => {
  const value = summarizePolicyCheck(report([op('Ed25519')]));
  assert.equal(value.outcome, 'inconclusive');
  assert.equal(value.reportAuthenticityVerified, false);
  assert.equal(value.sourceRevalidated, false);
  assert.equal(value.approvalRequired, true);
  assert.equal(summarizePolicyCheck(report()).outcome, 'inconclusive');
  const custom = summarizePolicyCheck(report([], { policyVersion: 'custom', policySha256: 'b'.repeat(64),
    semanticSkipped: undefined, coverage: { truncated: true } }));
  assert.equal(custom.reportedPolicyMatches, false);
  assert.equal(custom.coverage.analysisIncomplete, true);
});

test('policy projection counts unmatched lexical evidence separately', () => {
  const lexical = { file: 'private.js', line: 1, column: 1, algorithm: 'SHA-1', confidence: 'lexical' };
  const value = summarizePolicyCheck(report([op('SHA-1', 'hash')], {
    findings: [lexical, { ...lexical, context: 'comment' }, { ...lexical, line: 2 }]
  }));
  assert.equal(value.outcome, 'inconclusive');
  assert.equal(value.counts.blocked, 0);
  assert.equal(value.counts.lexicalOnly, 2);
});

test('policy projection rejects malformed evidence and oversized arrays', () => {
  for (const invalid of [null, report([{}]), report([{ ...op('SHA-1'), confidence: 'lexical' }]),
    report(Array.from({ length: 4097 }, () => op('SHA-1'))),
    report([{ ...op(null), possibleAlgorithms: Array(65).fill('SHA-1') }]),
    report([], { findings: [{ algorithm: 'SHA-1' }] }), report([], { unsupportedFiles: {} })]) {
    assert.deepEqual(summarizePolicyCheck(invalid), unavailable);
  }
});
