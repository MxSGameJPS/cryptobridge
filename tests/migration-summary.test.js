import test from 'node:test';
import assert from 'node:assert/strict';
import { prepareMigrationReview } from '../packages/migration/snapshot.js';
import { recordMigrationDecision } from '../packages/migration/decision.js';
import { summarizeMigrationReview } from '../packages/migration/summary.js';

const secret = 'unique-private-project-marker';
function report() {
  return {
    schemaVersion: '1.1', scannerVersion: '0.1.0', scannerBuild: 'a'.repeat(64),
    policyVersion: secret, policyBaseVersion: '0.6.0', policySha256: 'b'.repeat(64),
    findings: [{ algorithm: secret, file: secret + '.js', line: 5, column: 1, confidence: 'lexical' }],
    operations: [
      { file: secret + '.js', library: secret, method: secret, line: 1, column: 1,
        purpose: 'signature', algorithm: 'Ed25519', confidence: 'static-call', status: 'review' },
      { file: secret + '.js', library: secret, method: secret, line: 2, column: 1,
        purpose: 'signature', algorithm: 'Ed25519', confidence: 'static-call', status: 'review' },
      { file: 'another.js', library: 'jose', method: 'verify', line: 1, column: 1,
        purpose: 'verification', algorithm: null, confidence: 'static-call', status: 'unknown',
        possibleAlgorithms: ['SHA-1'], possibleAlgorithmStatuses: [{ algorithm: 'SHA-1', status: 'blocked' }],
        possibleAlgorithmsIncomplete: true },
      { file: 'third.js', library: 'jose', method: 'verify', line: 3, column: 1,
        purpose: secret, algorithm: secret, confidence: 'static-call', status: 'blocked' }
    ],
    coverage: { truncated: true },
    scopeExclusions: [{ path: secret, reason: 'explicit' }],
    inventory: {
      dependencies: [{ name: secret, range: secret, section: 'dependencies' },
        { name: 'private-package', range: '1.0.0', section: 'dependencies' }],
      resolved: [], warnings: [secret],
      lockfilePackages: [{ name: 'private-package', version: '1.0.0', file: 'yarn.lock' }]
    },
    limitations: secret
  };
}

function prepare(r = report()) {
  return { r, ...prepareMigrationReview(r) };
}

function summarize(p, record) {
  return summarizeMigrationReview(p.r, p.worklist, p.snapshot, record);
}

test('summary keeps counts and uncertainty without copying project values', () => {
  const p = prepare();
  const result = summarize(p);
  assert.equal(result.status, 'available');
  assert.equal(result.reviewState, 'investigation-required');
  assert.equal(result.provenance, 'reported');
  assert.equal(result.decisionStatus, 'not-provided');
  assert.deepEqual(result.coverage, { analysisIncomplete: true, scopeLimited: true });
  assert.equal(result.operations.groups, 3);
  assert.equal(result.operations.occurrences, 4);
  assert.equal(result.operations.investigationGroups, 2);
  assert.equal(result.operations.reviewGroups, 1);
  assert.equal(result.operations.byPurpose.signature, 2);
  assert.equal(result.operations.byPurpose.other, 1);
  for (const code of ['unresolved-algorithm', 'possible-policy-block', 'explicit-policy-block',
    'incomplete-candidates', 'unclassified-purpose']) assert.equal(result.operations.byReason[code], 1);
  assert.deepEqual(result.lexical, { groups: 1, occurrences: 1 });
  assert.deepEqual(result.dependencies, { entries: 2, usageUnconfirmedEntries: 1, lockfileEntries: 1 });
  for (const reason of ['analysis-incomplete', 'scope-limited', 'lexical-only-evidence',
    'dependency-usage-unconfirmed', 'lockfile-path-review-required']) assert.ok(result.reasons.includes(reason));
  const json = JSON.stringify(result);
  for (const value of [secret, 'private-package', 'Ed25519', 'SHA-1', 'another.js', 'third.js',
    'jose', 'yarn.lock', p.snapshot.evidenceSha256, p.snapshot.worklistSha256, p.r.scannerBuild]) {
    assert.equal(json.includes(value), false, value);
  }
  assert.equal(result.approvalRequired, true);
  assert.equal(result.executionAuthorized, false);
});

test('decision status is derived without exposing reviewer, date, decision or references', () => {
  const p = prepare();
  const value = recordMigrationDecision(p.r, p.worklist, p.snapshot, {
    reviewerId: secret, reviewedAt: '2026-01-01T00:00:00.000Z', decision: 'request-changes',
    artifacts: [{ kind: 'test-evidence', id: secret, sha256: 'c'.repeat(64) }]
  });
  const current = summarize(p, value);
  assert.equal(current.decisionStatus, 'current');
  for (const input of [secret, value.reviewedAt, value.decision, value.recordSha256, value.artifacts[0].sha256]) {
    assert.equal(JSON.stringify(current).includes(input), false);
  }
  const changed = report(); changed.operations[0].line++;
  assert.equal(summarize(prepare(changed), value).decisionStatus, 'stale');
  assert.equal(summarize(p, { ...value, executionAuthorized: true }).decisionStatus, 'invalid');
});

test('invalid snapshot or edited worklist yields only fixed unavailable metadata', () => {
  const p = prepare();
  const expected = { schemaVersion: '1.0', status: 'unavailable', approvalRequired: true, executionAuthorized: false };
  assert.deepEqual(summarize({ ...p, snapshot: { ...p.snapshot, evidenceSha256: 'f'.repeat(64) } }), expected);
  p.worklist.review.executionAuthorized = true;
  assert.deepEqual(summarize(p), expected);
  assert.deepEqual(summarizeMigrationReview(null, null, null), expected);
});

test('unavailable binding and absent provenance never become review authorization', () => {
  const missing = report(); delete missing.scannerBuild;
  assert.equal(summarize(prepare(missing)).provenance, 'incomplete');
  const oversized = report(); oversized.limitations = 'x'.repeat(16 * 1024 * 1024);
  assert.equal(summarize(prepare(oversized)).status, 'unavailable');
});

test('summary has a fixed compact serialization shape regardless of evidence cardinality', () => {
  const r = report();
  r.operations = Array.from({ length: 500 }, (_, line) => ({ ...r.operations[0], line: line + 1,
    file: secret + line + '.js' }));
  const p = prepare(r);
  const result = summarize(p);
  assert.equal(result.status, 'available');
  assert.equal(result.operations.groups, 500);
  assert.equal(result.operations.occurrences, 500);
  assert.ok(Buffer.byteLength(JSON.stringify(result), 'utf8') <= 4096);
  const roundTrip = JSON.parse(JSON.stringify(p));
  assert.deepEqual(summarize(roundTrip), result);
});

test('empty evidence and unmatched lexical mentions remain explicitly inconclusive', () => {
  const r = report(); r.operations = [];
  const result = summarize(prepare(r));
  assert.equal(result.reviewState, 'investigation-required');
  assert.ok(result.reasons.includes('no-operation-evidence'));
  assert.equal(result.operations.groups, 0);
  assert.equal(result.lexical.occurrences, 1);
});
