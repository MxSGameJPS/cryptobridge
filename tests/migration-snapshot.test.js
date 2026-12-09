import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { prepareMigrationReview, verifyMigrationReview } from '../packages/migration/snapshot.js';
import { migrationWorklist } from '../packages/migration/evidence.js';

const base = () => ({
  schemaVersion: '1.1', scannerVersion: '0.1.0', scannerBuild: 'a'.repeat(64),
  policyVersion: '0.6.0', policyBaseVersion: '0.6.0', policySha256: null,
  findings: [], operations: [{ file: 'app.js', line: 1, column: 1, library: 'node:crypto',
    method: 'sign', purpose: 'signature', algorithm: 'Ed25519', confidence: 'static-call',
    status: 'review', valueSources: ['keys.js'] }],
  coverage: { truncated: false }, inventory: { dependencies: [], resolved: [], warnings: [] }
});
const roundTrip = value => JSON.parse(JSON.stringify(value));

test('snapshot binds report evidence and worklist with separate native SHA-256 digests', () => {
  const report = base();
  const { worklist, snapshot } = prepareMigrationReview(report);
  assert.equal(snapshot.status, 'bound');
  assert.equal(snapshot.provenance, 'reported');
  assert.match(snapshot.evidenceSha256, /^[a-f0-9]{64}$/);
  assert.equal(snapshot.worklistSha256, createHash('sha256').update('cryptobridge-migration-worklist-v1')
    .update('\0').update(JSON.stringify(worklist)).digest('hex'));
  assert.notEqual(snapshot.evidenceSha256, snapshot.worklistSha256);
  assert.equal(snapshot.approvalRequired, true);
  assert.equal(snapshot.executionAuthorized, false);
  assert.equal(verifyMigrationReview(report, worklist, snapshot), true);
  assert.deepEqual(prepareMigrationReview(roundTrip(report)), prepareMigrationReview(report));
});

test('serialized plan output can be verified without recursively hashing derived fields', () => {
  const report = base();
  const { worklist, snapshot } = prepareMigrationReview(report);
  const saved = roundTrip({ ...report, worklist, reviewSnapshot: snapshot, migration: [] });
  assert.equal(verifyMigrationReview(saved, saved.worklist, saved.reviewSnapshot), true);
  const reordered = Object.fromEntries(Object.entries(saved).reverse());
  assert.equal(verifyMigrationReview(reordered, saved.worklist, saved.reviewSnapshot), true);
});

test('policy, scanner, scope, location and detailed evidence changes invalidate binding', () => {
  const report = base();
  const { worklist, snapshot } = prepareMigrationReview(report);
  const mutations = [
    r => { r.policyVersion = 'other'; },
    r => { r.policyBaseVersion = 'other'; },
    r => { r.policySha256 = 'b'.repeat(64); },
    r => { r.scannerVersion = '0.2.0'; },
    r => { r.scannerBuild = 'c'.repeat(64); },
    r => { r.coverage.truncated = true; },
    r => { r.scopeExclusions = [{ path: 'lib', reason: 'explicit' }]; },
    r => { r.operations[0].line++; },
    r => { r.operations[0].valueSources = ['other.js']; },
    r => { r.inventory.warnings.push('new warning'); },
    r => { r.findings.push({ file: 'other.js', line: 1, column: 1, algorithm: 'MD5', confidence: 'lexical' }); }
  ];
  for (const mutate of mutations) {
    const changed = base(); mutate(changed);
    assert.equal(verifyMigrationReview(changed, worklist, snapshot), false);
    assert.notEqual(prepareMigrationReview(changed).snapshot.evidenceSha256, snapshot.evidenceSha256);
  }
});

test('worklist edits and forged authorization fields fail verification', () => {
  const report = base();
  const { worklist, snapshot } = prepareMigrationReview(report);
  for (const mutate of [
    w => { w.review.executionAuthorized = true; },
    w => { w.operations[0].review.requirements = []; },
    w => { w.operations[0].locations[0].line = 99; },
    w => { w.operations[0].action = 'replace automatically'; }
  ]) {
    const changed = roundTrip(worklist); mutate(changed);
    assert.equal(verifyMigrationReview(report, changed, snapshot), false);
  }
  for (const change of [{ executionAuthorized: true }, { approvalRequired: false },
    { evidenceSha256: '0'.repeat(64) }, { schemaVersion: '2.0' }, { extra: true }]) {
    assert.equal(verifyMigrationReview(report, worklist, { ...snapshot, ...change }), false);
  }
});

test('missing and malformed provenance stays incomplete without inventing identity', () => {
  for (const change of [{ scannerBuild: undefined }, { scannerBuild: 'invalid' },
    { policyBaseVersion: undefined }, { policySha256: undefined },
    { policySha256: null, policyVersion: 'custom' }]) {
    const { snapshot } = prepareMigrationReview({ ...base(), ...change });
    assert.equal(snapshot.status, 'bound');
    assert.equal(snapshot.provenance, 'incomplete');
    assert.equal(snapshot.executionAuthorized, false);
  }
  const custom = { ...base(), policyVersion: 'custom', policySha256: 'b'.repeat(64) };
  assert.equal(prepareMigrationReview(custom).snapshot.provenance, 'reported');
});

test('binding is unavailable above the serialized evidence budget but retains worklist', () => {
  const report = { ...base(), limitations: 'x'.repeat(16 * 1024 * 1024) };
  const { worklist, snapshot } = prepareMigrationReview(report);
  assert.equal(snapshot.status, 'unavailable');
  assert.equal(snapshot.evidenceSha256, null);
  assert.equal(worklist.operations.length, 1);
  assert.equal(verifyMigrationReview(report, worklist, snapshot), false);
});

test('invalid schema and absent evidence collections cannot be verified', () => {
  const report = base();
  const { worklist, snapshot } = prepareMigrationReview(report);
  for (const bad of [null, {}, { ...report, schemaVersion: '2.0' }, { ...report, operations: null }]) {
    assert.throws(() => prepareMigrationReview(bad), /schema 1.1/);
    assert.equal(verifyMigrationReview(bad, worklist, snapshot), false);
  }
  assert.equal(verifyMigrationReview(report, worklist, null), false);
});

test('snapshot retains root lockfile evidence without promoting it to canonical inventory', () => {
  const original = base();
  const prior = prepareMigrationReview(original);
  const { evidenceSha256 } = prior.snapshot;
  for (const lockfilePackages of [[{ name: 'private-package', version: '1.2.3', file: 'yarn.lock' }], null, {}]) {
    const changed = { ...original, lockfilePackages };
    const next = prepareMigrationReview(changed);
    assert.notEqual(next.snapshot.evidenceSha256, evidenceSha256);
    assert.equal(verifyMigrationReview(changed, prior.worklist, prior.snapshot), false);
    assert.equal(next.worklist.review.state, 'investigation-required');
    assert.ok(next.worklist.review.reasons.includes('lockfile-path-review-required'));
    assert.deepEqual(next.worklist, migrationWorklist(changed));
    assert.equal(next.worklist.lockfilePackages, undefined);
    assert.equal(next.worklist.review.executionAuthorized, false);
    assert.equal(verifyMigrationReview(roundTrip(changed), next.worklist, next.snapshot), true);
  }
  const empty = prepareMigrationReview({ ...original, lockfilePackages: [] });
  assert.notEqual(empty.snapshot.evidenceSha256, evidenceSha256);
  assert.deepEqual(empty.worklist, prior.worklist);
});
