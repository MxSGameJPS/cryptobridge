import test from 'node:test';
import assert from 'node:assert/strict';
import { exportRegisteredCbom } from '../packages/agents/cbom-export.js';
import { policy } from '../packages/policy/index.js';

const unavailable = { schemaVersion: '1.0', status: 'unavailable', approvalRequired: true, executionAuthorized: false };
const op = (algorithm, extra = {}) => ({
  file: 'private-source.js', line: 42, column: 1, confidence: 'static-call',
  algorithm, purpose: 'encryption', library: 'node:crypto', ...extra
});
const report = (operations = [], extra = {}) => ({
  schemaVersion: '1.1', findings: [], operations, coverage: { truncated: false },
  scopeExclusions: [], unsupportedFiles: [], skipped: [], semanticSkipped: [], lexicalSkipped: [],
  inventory: { warnings: [] }, ...extra
});
const prop = (bom, name) => bom.properties.find(item => item.name === 'cryptobridge:' + name)?.value;

test('registered CBOM preserves known algorithm evidence without locations or arbitrary metadata', () => {
  const input = report([op('AES-GCM', { parameters: { parameterSetIdentifier: '256', secret: 'PRIVATE' } }),
    op('AES-GCM', { parameters: { parameterSetIdentifier: '256' } })], {
    scannerBuild: 'a'.repeat(64), scannerVersion: 'PRIVATE', policyVersion: 'PRIVATE', policySha256: 'b'.repeat(64),
    inventory: { warnings: [], dependencies: [{ name: 'PRIVATE' }] }
  });
  const result = exportRegisteredCbom(input);
  assert.equal(result.status, 'available');
  assert.equal(result.cbom.bomFormat, 'CycloneDX');
  assert.equal(result.cbom.specVersion, '1.6');
  assert.equal(result.cbom.components.length, 1);
  const [asset] = result.cbom.components;
  assert.equal(asset.name, 'AES-GCM');
  assert.equal(asset.cryptoProperties.algorithmProperties.parameterSetIdentifier, '256');
  assert.equal(prop(asset, 'occurrence-count'), '2');
  assert.equal(Object.hasOwn(asset, 'evidence'), false);
  assert.equal(result.reportAuthenticityVerified, false);
  assert.equal(result.sourceRevalidated, false);
  assert.equal(result.executionAuthorized, false);
  for (const marker of ['private-source.js', 'PRIVATE', 'a'.repeat(64), 'b'.repeat(64), 'node:crypto', 'redacted']) {
    assert.equal(JSON.stringify(result).includes(marker), false);
  }
  assert.deepEqual(exportRegisteredCbom(input), result);
});

test('CBOM retains unresolved and unsigned evidence without creating confirmed assets', () => {
  const result = exportRegisteredCbom(report([op(null, { possibleAlgorithms: ['AES-GCM', 'AES-CBC'],
    possibleAlgorithmsIncomplete: true }), op('none')]));
  assert.equal(result.status, 'available');
  assert.deepEqual(result.cbom.components, []);
  assert.equal(prop(result.cbom, 'unresolved-operations'), '1');
  assert.equal(prop(result.cbom, 'unsigned-jose-evidence'), '1');
  assert.equal(prop(result.cbom, 'partial-alternative-operations'), '1');
  assert.deepEqual(JSON.parse(prop(result.cbom, 'possible-algorithm-counts')), { 'AES-CBC': 1, 'AES-GCM': 1 });
});

test('CBOM marks missing and truncated coverage without exposing skip paths', () => {
  for (const extra of [{ scopeExclusions: undefined }, { coverage: { truncated: true } },
    { skipped: ['private-source.js'] }]) {
    const result = exportRegisteredCbom(report([], extra));
    assert.equal(result.status, 'available');
    assert.equal(prop(result.cbom, 'coverage'), 'incomplete or unknown');
    assert.equal(JSON.stringify(result).includes('private-source.js'), false);
  }
});

test('CBOM rejects arbitrary algorithm labels and malformed or excessive evidence', () => {
  for (const invalid of [null, report([op('PRIVATE')]), report([op(null, { possibleAlgorithms: ['PRIVATE'] })]),
    report([op('__proto__')]), report([op('RSA', { confidence: 'lexical' })]),
    report([op('RSA', { file: '' })]), report([op(null, { possibleAlgorithms: Array(65).fill('RSA') })]),
    report(Array.from({ length: 4097 }, () => op('RSA')))]) {
    assert.deepEqual(exportRegisteredCbom(invalid), unavailable);
  }
});

test('CBOM refuses an oversized response without truncating the inventory', () => {
  const operations = Object.keys(policy.statuses).map(algorithm => op(algorithm));
  assert.deepEqual(exportRegisteredCbom(report(operations)), unavailable);
});

test('minimized CBOM explicitly marks candidate group omission without revealing grouping', () => {
  const input = report([
    op(null, { possibleAlgorithms: [], possibleAlgorithmsIncomplete: true }),
    op(null, { possibleAlgorithms: ['AES-GCM'], possibleAlgorithmsIncomplete: true }),
    op(null, { possibleAlgorithms: ['AES-CBC'], possibleAlgorithmsIncomplete: false, algorithmRole: 'allowlist' })
  ]);
  const result = exportRegisteredCbom(input);
  assert.equal(result.status, 'available');
  assert.equal(prop(result.cbom, 'unresolved-operations'), '3');
  assert.equal(prop(result.cbom, 'partial-alternative-operations'), '1');
  assert.equal(prop(result.cbom, 'candidate-group-disclosure'), 'omitted: minimized export');
  for (const name of ['candidate-groups', 'candidate-group-detail', 'candidate-location-detail']) {
    assert.equal(prop(result.cbom, name), undefined);
  }
  assert.ok(!JSON.stringify(result).includes('private-source.js'));
  assert.ok(Buffer.byteLength(JSON.stringify(result), 'utf8') <= 4096);
  const empty = exportRegisteredCbom(report([op(null, { possibleAlgorithms: [] })]));
  assert.equal(empty.status, 'available');
  assert.equal(prop(empty.cbom, 'candidate-group-disclosure'), undefined);
});
