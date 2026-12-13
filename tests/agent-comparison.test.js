import test from 'node:test';
import assert from 'node:assert/strict';
import { summarizeReportComparison } from '../packages/agents/comparison.js';

const unavailable = { schemaVersion: '1.0', status: 'unavailable', approvalRequired: true, executionAuthorized: false };
const evidence = (file = 'private-source.js', algorithm = 'Ed25519') => ({
  file, algorithm, library: 'node:crypto', method: 'sign', purpose: 'signature', confidence: 'static-call'
});
const report = (operations = [], extra = {}) => ({
  schemaVersion: '1.1', scannerVersion: '0.1.0', scannerBuild: 'a'.repeat(64),
  policyVersion: '0.6.1', policyBaseVersion: '0.6.1', policySha256: null,
  findings: [], operations, coverage: { truncated: false }, inventory: { warnings: [] }, ...extra
});

test('comparison minimizes existing evidence diff without leaking identifiers or claiming regressions', () => {
  const before = report([evidence(), evidence()]);
  const after = report([evidence('other-private.js', 'ML-DSA')], {
    findings: [evidence('private-lexical.js', 'SHA-1')]
  });
  const value = summarizeReportComparison(before, after);
  assert.equal(value.status, 'available');
  assert.deepEqual(value.operations, { changedGroups: 2, addedOccurrences: 1, removedOccurrences: 2 });
  assert.deepEqual(value.lexical, { changedGroups: 1, addedOccurrences: 1, removedOccurrences: 0 });
  assert.deepEqual(value.provenance, { scanner: 'matching', policy: 'matching' });
  assert.equal(value.projectIdentityVerified, false);
  assert.equal(value.securityRegressionEstablished, false);
  assert.equal(value.executionAuthorized, false);
  for (const marker of ['private', 'Ed25519', 'ML-DSA', 'SHA-1', 'node:crypto', 'a'.repeat(64)]) {
    assert.equal(JSON.stringify(value).includes(marker), false);
  }
});

test('equal counts do not establish project identity or security equivalence', () => {
  const value = summarizeReportComparison(report([evidence()]), report([evidence()]));
  assert.deepEqual(value.operations, { changedGroups: 0, addedOccurrences: 0, removedOccurrences: 0 });
  assert.equal(value.projectIdentityVerified, false);
  assert.equal(value.securityRegressionEstablished, false);
});

test('comparison keeps missing provenance unknown and flags differing policy and incomplete coverage', () => {
  const before = report([], { scannerBuild: undefined, coverage: { truncated: true } });
  const after = report([], { policySha256: 'b'.repeat(64),
    unsupportedFiles: [{ kind: 'configuration' }] });
  const value = summarizeReportComparison(before, after);
  assert.deepEqual(value.provenance, { scanner: 'unknown', policy: 'different' });
  assert.equal(value.coverage.before.analysisIncomplete, true);
  assert.equal(value.coverage.after.scopeLimited, true);
  assert.equal(summarizeReportComparison(report(), report([], { scannerBuild: 'b'.repeat(64) })).provenance.scanner, 'different');
});

test('comparison rejects malformed reports and excessive evidence instead of returning partial counts', () => {
  for (const invalid of [null, report([], { schemaVersion: '1.0' }),
    report([{}]), report([evidence('x'.repeat(1025))]),
    report(Array.from({ length: 4097 }, () => evidence())),
    report([{ ...evidence(), possibleAlgorithms: Array(65).fill('Ed25519') }]),
    report([], { unsupportedFiles: {} })]) {
    assert.deepEqual(summarizeReportComparison(report(), invalid), unavailable);
  }
});

test('comparison distinguishes unreviewed nested infrastructure from generic scope limitations', () => {
  const base = report([], { unsupportedFiles: [{ kind: 'configuration' }], scopeExclusions: [] });
  const nested = { ...base, scopeExclusions: [{ reason: 'infrastructure', path: 'private/node_modules' }] };
  const ordinary = { ...base, scopeExclusions: [{ reason: 'infrastructure', path: 'node_modules' }] };
  const value = summarizeReportComparison(base, nested);
  assert.equal(value.status, 'available');
  assert.equal(value.coverage.before.scopeLimited, true);
  assert.equal(value.coverage.after.scopeLimited, true);
  assert.equal(value.coverage.before.unreviewedExclusion, false);
  assert.equal(value.coverage.after.unreviewedExclusion, true);
  assert.equal(summarizeReportComparison(nested, base).coverage.before.unreviewedExclusion, true);
  assert.equal(summarizeReportComparison(base, ordinary).coverage.after.unreviewedExclusion, false);
  assert.equal(JSON.stringify(value).includes('private/node_modules'), false);
  assert.equal(value.executionAuthorized, false);
});

test('R5-04 missing exclusion metadata does not mean complete coverage', () => {
  const legacy = report();
  const current = { ...legacy, scopeExclusions: [] };
  for (const [before, after, side, other] of [[legacy, current, 'before', 'after'], [current, legacy, 'after', 'before']]) {
    const value = summarizeReportComparison(before, after);
    assert.equal(value.status, 'available');
    assert.equal(value.coverage[side].analysisIncomplete, true);
    assert.equal(value.coverage[other].analysisIncomplete, false);
    assert.equal(value.executionAuthorized, false);
    assert.equal(value.securityRegressionEstablished, false);
  }
});
