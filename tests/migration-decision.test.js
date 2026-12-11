import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { validateMigrationResponse } from '../packages/agents/report-response.js';
import { summarizeMigrationReview } from '../packages/migration/summary.js';
import { prepareMigrationReview } from '../packages/migration/snapshot.js';
import { recordMigrationDecision, assessMigrationDecision, verifyMigrationArtifacts } from '../packages/migration/decision.js';

function report() {
  return { schemaVersion: '1.1', scannerVersion: '0.1.0', scannerBuild: 'a'.repeat(64),
    policyVersion: '0.6.1', policyBaseVersion: '0.6.1', policySha256: null,
    findings: [], operations: [{ file: 'app.js', line: 1, column: 1, library: 'node:crypto',
      method: 'sign', purpose: 'signature', algorithm: 'Ed25519', confidence: 'static-call', status: 'review' }],
    coverage: { truncated: false }, inventory: { dependencies: [], resolved: [], warnings: [] } };
}

function input() {
  return { reviewerId: 'reviewer-01', reviewedAt: '2026-01-01T00:00:00.000Z',
    decision: 'recommend-review', artifacts: [
      { kind: 'test-evidence', id: 'test-run-1', sha256: 'b'.repeat(64) },
      { kind: 'rollback-plan', id: 'rollback-1', sha256: 'c'.repeat(64) },
      { kind: 'compatibility-review', id: 'compatibility-1', sha256: 'd'.repeat(64) },
      { kind: 'key-lifecycle-review', id: 'key-lifecycle-1', sha256: 'e'.repeat(64) }
    ] };
}

function prepare(r = report()) {
  const { worklist, snapshot } = prepareMigrationReview(r);
  return { r, worklist, snapshot };
}

function record(p, metadata = input()) {
  return recordMigrationDecision(p.r, p.worklist, p.snapshot, metadata);
}

function assess(p, value) {
  return assessMigrationDecision(p.r, p.worklist, p.snapshot, value);
}

test('decision references exact snapshot and remains non-authorizing after JSON persistence', () => {
  const p = prepare();
  const metadata = input();
  const value = record(p, metadata);
  assert.equal(value.evidenceSha256, p.snapshot.evidenceSha256);
  assert.equal(value.worklistSha256, p.snapshot.worklistSha256);
  assert.match(value.recordSha256, /^[a-f0-9]{64}$/);
  assert.deepEqual(value, record(p, metadata));
  assert.deepEqual(assess(p, JSON.parse(JSON.stringify(value))), {
    status: 'current', artifactsVerified: false, approvalRequired: true, executionAuthorized: false
  });
  metadata.artifacts[0].sha256 = 'e'.repeat(64);
  assert.equal(value.artifacts[0].sha256, 'b'.repeat(64));
});

test('changed policy, scanner, evidence or scope makes a preserved decision stale', () => {
  const value = record(prepare());
  for (const mutate of [
    r => { r.policyVersion = 'custom'; r.policySha256 = 'e'.repeat(64); },
    r => { r.scannerBuild = 'e'.repeat(64); },
    r => { r.operations[0].line = 2; },
    r => { r.coverage.truncated = true; },
    r => { r.scopeExclusions = [{ path: 'legacy', reason: 'explicit' }]; }
  ]) {
    const changed = report(); mutate(changed);
    assert.equal(assess(prepare(changed), value).status, 'stale');
  }
});

test('invalid current snapshot and tampered worklist are not mistaken for stale evidence', () => {
  const p = prepare();
  const value = record(p);
  p.worklist.review.executionAuthorized = true;
  assert.equal(assess(p, value).status, 'invalid');
  assert.throws(() => record(p), /snapshot does not match/);
});

test('recommendation requires reviewable evidence and all four artifact kinds', () => {
  for (const change of [
    r => { r.coverage.truncated = true; },
    r => { delete r.scannerBuild; },
    r => { r.operations[0].status = 'blocked'; }
  ]) {
    const r = report(); change(r);
    const p = prepare(r);
    assert.throws(() => record(p), /recommendation requires/);
    assert.equal(assess(p, record(p, { ...input(), decision: 'defer', artifacts: [] })).status, 'current');
  }
  const p = prepare();
  for (const omitted of input().artifacts) {
    assert.throws(() => record(p, { ...input(), artifacts: input().artifacts.filter(item => item.kind !== omitted.kind) }),
      /recommendation requires/);
  }
  assert.equal(record(p, { ...input(), decision: 'request-changes', artifacts: [] }).executionAuthorized, false);
});

test('forged authorization, altered metadata, artifact digests and record hashes are invalid', () => {
  const p = prepare();
  const value = record(p);
  for (const change of [
    { decision: 'defer' }, { reviewerId: 'other' }, { reviewedAt: '2026-01-02T00:00:00.000Z' },
    { executionAuthorized: true }, { approvalRequired: false }, { schemaVersion: '2.0' },
    { evidenceSha256: '0'.repeat(64) }, { worklistSha256: '0'.repeat(64) },
    { recordSha256: '0'.repeat(64) }, { extra: true },
    { artifacts: value.artifacts.map(item => ({ ...item, sha256: '0'.repeat(64) })) }
  ]) assert.equal(assess(p, { ...value, ...change }).status, 'invalid');
  assert.equal(assess(p, null).status, 'invalid');
});

test('metadata rejects unsupported decisions, arbitrary fields, paths, invalid dates and oversized collections', () => {
  const p = prepare();
  for (const change of [
    { decision: 'approved' }, { reviewerId: '../reviewer' }, { reviewerId: 'x'.repeat(129) },
    { reviewedAt: '2026-02-30T00:00:00.000Z' }, { reviewedAt: '2026-01-01' },
    { executionAuthorized: true }, { artifacts: Array(33).fill(input().artifacts[0]) },
    { artifacts: Array(1) }, { artifacts: null }, { artifacts: [input().artifacts[0], input().artifacts[0]] },
    { artifacts: [{ ...input().artifacts[0], id: '/tmp/test' }] },
    { artifacts: [{ ...input().artifacts[0], sha256: 'not a digest' }] },
    { artifacts: [{ ...input().artifacts[0], kind: 'arbitrary' }] },
    { artifacts: [{ ...input().artifacts[0], content: 'unrequested raw evidence' }] }
  ]) assert.throws(() => record(p, { ...input(), ...change }), TypeError);
});

test('opaque references are never resolved and no report content is copied into a decision', () => {
  const p = prepare();
  const value = record(p);
  assert.equal(JSON.stringify(value).includes('app.js'), false);
  assert.equal(JSON.stringify(value).includes('Ed25519'), false);
  assert.equal(assess(p, value).status, 'current');
  assert.deepEqual(Object.keys(value).sort(), [
    'schemaVersion', 'reviewerId', 'reviewedAt', 'decision', 'artifacts',
    'evidenceSha256', 'worklistSha256', 'recordSha256', 'approvalRequired', 'executionAuthorized'
  ].sort());
});

test('a previously consistent recommendation without key lifecycle evidence is not current', () => {
  const p = prepare();
  const { recordSha256: previousDigest, ...payload } = record(p);
  assert.equal(typeof previousDigest, 'string');
  payload.artifacts = payload.artifacts.filter(item => item.kind !== 'key-lifecycle-review');
  const recordSha256 = createHash('sha256').update('cryptobridge-migration-decision-v1')
    .update('\0').update(JSON.stringify(payload)).digest('hex');
  const legacy = JSON.parse(JSON.stringify({ ...payload, recordSha256 }));
  assert.deepEqual(assess(p, legacy), { status: 'invalid', artifactsVerified: false, approvalRequired: true, executionAuthorized: false });
  const summary = summarizeMigrationReview(p.r, p.worklist, p.snapshot, legacy);
  assert.equal(summary.status, 'available');
  assert.equal(summary.decisionStatus, 'invalid');
  assert.equal(summary.executionAuthorized, false);
  assert.equal(summary.approvalRequired, true);
  assert.ok(!JSON.stringify(summary).includes('key-lifecycle-1'));
  for (const decision of ['defer', 'request-changes']) {
    const nonRecommendation = record(p, { ...input(), decision, artifacts: [] });
    assert.equal(assess(p, nonRecommendation).status, 'current');
    assert.equal(nonRecommendation.executionAuthorized, false);
  }
});

test('recommendations require explicit inventory collections even with every artifact reference', () => {
  for (const field of ['dependencies', 'resolved', 'warnings']) {
    const r = report();
    delete r.inventory[field];
    const p = prepare(r);
    assert.equal(p.snapshot.status, 'bound');
    assert.ok(p.worklist.review.reasons.includes('missing-dependency-inventory'));
    assert.throws(() => record(p), /recommendation requires/);
    const deferred = record(p, { ...input(), decision: 'defer', artifacts: [] });
    assert.equal(assess(p, deferred).status, 'current');
    const summary = summarizeMigrationReview(r, p.worklist, p.snapshot, deferred);
    assert.equal(summary.reviewState, 'investigation-required');
    assert.ok(summary.reasons.includes('missing-dependency-inventory'));
    assert.equal(summary.executionAuthorized, false);
  }
});

test('root lockfile evidence invalidates a prior recommendation and requires investigation', () => {
  const previous = prepare();
  const recommendation = record(previous);
  const r = report();
  r.lockfilePackages = [{ name: 'private-lockfile-package', version: '1.2.3', file: 'yarn.lock' }];
  const p = prepare(r);
  assert.equal(assess(p, recommendation).status, 'stale');
  assert.throws(() => record(p), /recommendation requires/);
  const deferred = record(p, { ...input(), decision: 'defer', artifacts: [] });
  const summary = summarizeMigrationReview(r, p.worklist, p.snapshot, deferred);
  assert.equal(summary.status, 'available');
  assert.equal(summary.reviewState, 'investigation-required');
  assert.equal(summary.decisionStatus, 'current');
  assert.ok(summary.reasons.includes('lockfile-path-review-required'));
  assert.equal(summary.dependencies.lockfileEntries, 0);
  assert.equal(summary.approvalRequired, true);
  assert.equal(summary.executionAuthorized, false);
  assert.ok(!JSON.stringify(summary).includes('private-lockfile-package'));
  assert.ok(!JSON.stringify(summary).includes('yarn.lock'));
  r.lockfilePackages[0].version = '2.0.0';
  assert.equal(assess(prepare(r), deferred).status, 'stale');
});

test('lockfile status cannot be concealed by omitting its warning', () => {
  const r = report();
  r.inventory.lockfiles = [{ file: 'private.lock', status: 'parsed' }];
  const prior = prepare(r);
  const recommendation = record(prior);
  const changed = structuredClone(r);
  changed.inventory.lockfiles[0].status = 'partial';
  const next = prepare(changed);
  assert.equal(assess(next, recommendation).status, 'stale');
  assert.throws(() => record(next), /recommendation requires/);
  const deferred = record(next, { ...input(), decision: 'defer', artifacts: [] });
  const summary = summarizeMigrationReview(changed, next.worklist, next.snapshot, deferred);
  assert.equal(summary.status, 'available');
  assert.equal(summary.reviewState, 'investigation-required');
  assert.equal(summary.decisionStatus, 'current');
  assert.ok(summary.reasons.includes('lockfile-path-review-required'));
  assert.equal(summary.executionAuthorized, false);
  assert.ok(!JSON.stringify(summary).includes('private.lock'));
});

test('unconfirmed operation metadata cannot support a migration recommendation', () => {
  const previous = prepare();
  const recommendation = record(previous);
  for (const change of [
    { confidence: 'lexical' }, { confidence: undefined }, { line: 0 }, { line: 1.5 },
    { column: undefined }, { column: Number.MAX_SAFE_INTEGER + 1 },
    { file: '' }, { library: '' }, { method: ' ' }, { algorithm: '' }, { algorithm: 123 }
  ]) {
    const r = report();
    Object.assign(r.operations[0], change);
    const p = prepare(r);
    assert.equal(p.snapshot.status, 'bound');
    assert.equal(p.worklist.review.state, 'investigation-required');
    assert.ok(p.worklist.review.reasons.includes('unconfirmed-operation-evidence'));
    assert.equal(assess(p, recommendation).status, 'stale');
    assert.throws(() => record(p), /recommendation requires/);
    const deferred = record(p, { ...input(), decision: 'defer', artifacts: [] });
    assert.equal(assess(p, deferred).status, 'current');
    const summary = summarizeMigrationReview(r, p.worklist, p.snapshot, deferred);
    assert.equal(summary.status, 'available');
    assert.equal(summary.reviewState, 'investigation-required');
    assert.ok(summary.reasons.includes('unconfirmed-operation-evidence'));
    assert.equal(summary.executionAuthorized, false);
    assert.deepEqual(validateMigrationResponse(summary), summary);
  }
  assert.equal(previous.worklist.review.state, 'review-required');
  assert.ok(!previous.worklist.review.reasons.includes('unconfirmed-operation-evidence'));
});

test('decision captures validated metadata and artifact fields once', () => {
  const p = prepare();
  const metadata = input();
  const expected = record(p, metadata);
  const reads = [];
  const capture = (object, field, first, second) => {
    let count = 0;
    Object.defineProperty(object, field, {
      get() { reads.push(field); return ++count === 1 ? first : second; }
    });
  };
  capture(metadata, 'reviewerId', metadata.reviewerId, '../invalid');
  capture(metadata, 'reviewedAt', metadata.reviewedAt, 'invalid');
  capture(metadata, 'decision', metadata.decision, 'approved');
  const artifacts = metadata.artifacts;
  capture(metadata, 'artifacts', artifacts, []);
  const first = artifacts[0];
  capture(artifacts, '0', first, null);
  capture(first, 'kind', first.kind, 'arbitrary');
  capture(first, 'id', first.id, '../invalid');
  capture(first, 'sha256', first.sha256, 'invalid');
  const value = record(p, metadata);
  assert.deepEqual(value, expected);
  assert.deepEqual(reads, ['reviewerId', 'reviewedAt', 'decision', 'artifacts', '0', 'kind', 'id', 'sha256']);
  assert.equal(assess(p, JSON.parse(JSON.stringify(value))).status, 'current');
  assert.equal(value.executionAuthorized, false);
});

test('decision bounds indexed artifact references independently of custom iterators', () => {
  const p = prepare();
  const metadata = input();
  const expected = record(p, metadata);
  metadata.artifacts[Symbol.iterator] = function* () {
    throw new Error('Unexpected caller iterator');
  };
  assert.deepEqual(record(p, metadata), expected);

  const empty = [];
  empty[Symbol.iterator] = function* () { yield* input().artifacts; };
  assert.throws(() => record(p, { ...input(), artifacts: empty }), /recommendation requires/);
  const deferred = record(p, { ...input(), decision: 'defer', artifacts: empty });
  assert.deepEqual(deferred.artifacts, []);
  assert.equal(assess(p, deferred).status, 'current');

  const inherited = Array(1);
  Object.setPrototypeOf(inherited, Object.assign(Object.create(Array.prototype), { 0: input().artifacts[0] }));
  const oversized = Array.from({ length: 33 }, (_, index) => ({ ...input().artifacts[0], id: 'test-' + index }));
  oversized[Symbol.iterator] = function* () {};
  for (const artifacts of [Array(1), inherited, oversized]) {
    assert.throws(() => record(p, { ...input(), decision: 'defer', artifacts }), TypeError);
  }

  const maximum = Array.from({ length: 32 }, (_, index) => ({ ...input().artifacts[0], id: 'test-' + index }));
  const bounded = record(p, { ...input(), decision: 'defer', artifacts: maximum });
  assert.equal(bounded.artifacts.length, 32);
  assert.equal(assess(p, bounded).status, 'current');
  assert.equal(bounded.executionAuthorized, false);
});

test('decision currency never asserts that artifact bytes have been verified', () => {
  const p = prepare();
  const metadata = input();
  const supplied = metadata.artifacts.map(({ kind, id }) => ({
    kind, id, bytes: Buffer.from(kind + ':' + id)
  }));
  metadata.artifacts.forEach((item, index) => {
    item.sha256 = createHash('sha256').update(supplied[index].bytes).digest('hex');
  });
  const value = record(p, metadata);
  assert.equal(assess(p, value).status, 'current');
  assert.equal(assess(p, value).artifactsVerified, false);
  assert.equal(verifyMigrationArtifacts(p.r, p.worklist, p.snapshot, value, []).status, 'unverified');
  assert.equal(verifyMigrationArtifacts(p.r, p.worklist, p.snapshot, value, supplied).status, 'verified');
  assert.equal(assess(p, value).artifactsVerified, false);
  const changed = report();
  changed.operations[0].line = 2;
  assert.equal(assess(prepare(changed), value).artifactsVerified, false);
  assert.equal(assess(p, null).artifactsVerified, false);
  metadata.artifacts[0].sha256 = '0'.repeat(64);
  const opaque = record(p, metadata);
  assert.equal(assess(p, opaque).artifactsVerified, false);
  assert.equal(verifyMigrationArtifacts(p.r, p.worklist, p.snapshot, opaque, supplied).status, 'mismatch');
});
