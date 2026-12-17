import test from 'node:test';
import assert from 'node:assert/strict';
import { migrationWorklist } from '../packages/migration/evidence.js';

const base = { file: 'app.js', line: 1, column: 1, library: 'node:crypto', method: 'sign',
  purpose: 'signature', algorithm: 'Ed25519', confidence: 'static-call', status: 'review' };
function report(operations = [base], extra = {}) {
  return { policyVersion: '1.0', findings: [], operations, coverage: { truncated: false },
    inventory: { dependencies: [], resolved: [], warnings: [] }, ...extra };
}

test('review contract never authorizes execution even for complete evidence', () => {
  const worklist = migrationWorklist(report());
  assert.equal(worklist.review.state, 'review-required');
  assert.equal(worklist.review.executionAuthorized, false);
  assert.equal(worklist.review.approvalRequired, true);
  const review = worklist.operations[0].review;
  assert.equal(review.state, 'review-required');
  assert.equal(review.executionAuthorized, false);
  assert.ok(review.requirements.includes('preserve-signature-format'));
  assert.ok(review.requirements.includes('define-isolated-rollback'));
  assert.ok(worklist.review.requirements.includes('obtain-explicit-maintainer-approval'));
});

test('unresolved and blocked candidates retain distinct review reasons', () => {
  const result = migrationWorklist(report([{ ...base, algorithm: null, status: 'unknown',
    possibleAlgorithms: ['SHA-1'], possibleAlgorithmsIncomplete: true,
    possibleAlgorithmStatuses: [{ algorithm: 'SHA-1', status: 'blocked' }] }]));
  assert.deepEqual(result.operations[0].review.reasons,
    ['unresolved-algorithm', 'incomplete-candidates', 'unknown-policy-assessment', 'possible-policy-block']);
  assert.equal(result.review.state, 'investigation-required');
  assert.equal(result.operations[0].priority, 'investigate');
});

test('policy blocks and allowlists are not authorization or observed use', () => {
  const result = migrationWorklist(report([{ ...base, status: 'blocked', algorithmRole: 'allowlist', purpose: 'verification' }]));
  const item = result.operations[0];
  assert.ok(item.review.reasons.includes('explicit-policy-block'));
  assert.ok(item.review.reasons.includes('allowlist-not-observed-use'));
  assert.equal(item.review.requirements.filter(value => value === 'review-accepted-algorithms').length, 1);
  assert.equal(item.review.executionAuthorized, false);
});

test('incomplete scope, lexical evidence and dependency uncertainty are preserved', () => {
  const result = migrationWorklist(report([base], { coverage: { truncated: true },
    scopeExclusions: [{ path: 'generated', reason: 'generated-directory' }],
    findings: [{ algorithm: 'MD5', context: 'comment' }],
    inventory: { dependencies: [{ name: 'jose', range: '^6', section: 'dependencies' }],
      lockfilePackages: [{ name: 'jose', version: '6.0.0', file: 'yarn.lock' }] } }));
  for (const reason of ['analysis-incomplete', 'scope-limited', 'lexical-only-evidence',
    'dependency-usage-unconfirmed', 'lockfile-path-review-required']) assert.ok(result.review.reasons.includes(reason));
  assert.equal(result.incomplete, true);
});

test('absent evidence and an empty scan never imply readiness', () => {
  const absent = migrationWorklist({});
  for (const reason of ['analysis-incomplete', 'no-operation-evidence', 'missing-evidence-collections',
    'missing-dependency-inventory', 'missing-policy-version']) assert.ok(absent.review.reasons.includes(reason));
  assert.equal(migrationWorklist(report([])).review.state, 'investigation-required');
});

test('review requirements distinguish decryption and signature digest from signing', () => {
  const result = migrationWorklist(report([
    { ...base, purpose: 'decryption', algorithm: 'AES' },
    { ...base, purpose: 'signature-digest', algorithm: 'SHA-256', line: 2 },
    { ...base, purpose: 'unrecognized', line: 3, status: undefined }
  ]));
  const byPurpose = new Map(result.operations.map(item => [item.purpose, item.review]));
  assert.ok(byPurpose.get('decryption').requirements.includes('preserve-existing-ciphertext'));
  assert.ok(byPurpose.get('signature-digest').requirements.includes('resolve-signing-scheme'));
  assert.ok(byPurpose.get('unrecognized').reasons.includes('unclassified-purpose'));
  assert.ok(byPurpose.get('unrecognized').reasons.includes('unknown-policy-assessment'));
});

test('review output is deterministic under operation reordering and contains no replacement instructions', () => {
  const items = [base, { ...base, line: 3, status: 'verify-context' }];
  const first = migrationWorklist(report(items));
  assert.deepEqual(first, migrationWorklist(report([...items].reverse())));
  assert.ok(first.operations.every(item => item.review.executionAuthorized === false));
  assert.equal(first.review.executionAuthorized, false);
});

test('missing inventory collections cannot be interpreted as explicitly empty inventory', () => {
  for (const inventory of [{}, { dependencies: [], resolved: [] },
    { dependencies: [], warnings: [] }, { resolved: [], warnings: [] },
    { dependencies: null, resolved: [], warnings: [] },
    { dependencies: [], resolved: null, warnings: [] },
    { dependencies: [], resolved: [], warnings: null }]) {
    const result = migrationWorklist(report([base], { inventory }));
    assert.equal(result.review.state, 'investigation-required');
    assert.ok(result.review.reasons.includes('missing-dependency-inventory'));
    assert.equal(result.review.executionAuthorized, false);
  }
  const complete = migrationWorklist(report());
  assert.equal(complete.review.state, 'review-required');
  assert.ok(!complete.review.reasons.includes('missing-dependency-inventory'));
});

test('noncanonical root lockfile evidence cannot be treated as confirmed inventory', () => {
  for (const value of [[{ name: 'jose', version: '6.0.0', file: 'yarn.lock' }], null, {}, 'unexpected']) {
    const result = migrationWorklist(report([base], { lockfilePackages: value }));
    assert.equal(result.review.state, 'investigation-required');
    assert.ok(result.review.reasons.includes('lockfile-path-review-required'));
    assert.equal(result.lockfilePackages, undefined);
    assert.equal(result.review.executionAuthorized, false);
  }
  assert.deepEqual(migrationWorklist(report([base], { lockfilePackages: [] })), migrationWorklist(report()));
});

test('uncertain lockfile status independently requires path review even without warnings', () => {
  for (const lockfiles of [null, {}, [null], [{ file: '', status: 'parsed' }],
    ...['partial', 'unsupported', 'unreadable', 'unknown', undefined].map(status => [{ file: 'private.lock', status }])]) {
    const r = report();
    r.inventory.lockfiles = lockfiles;
    const result = migrationWorklist(r);
    assert.equal(result.review.state, 'investigation-required');
    assert.ok(result.review.reasons.includes('lockfile-path-review-required'));
    assert.equal(result.review.executionAuthorized, false);
  }
  for (const lockfiles of [[], [{ file: 'npm-shrinkwrap.json', status: 'parsed' },
    { file: 'package-lock.json', status: 'superseded' }]]) {
    const r = report();
    r.inventory.lockfiles = lockfiles;
    assert.equal(migrationWorklist(r).review.state, 'review-required');
  }
});
