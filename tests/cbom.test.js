import test from 'node:test';
import assert from 'node:assert/strict';
import { toCbom } from '../packages/reports/cbom.js';

test('CBOM groups static evidence, excludes lexical mentions and retains unknown counts', () => {
  const operation = { file: 'private.js', algorithm: 'ML-KEM', confidence: 'static-call' };
  const report = {
    schemaVersion: '1.1',
    findings: [{ algorithm: 'MD5' }],
    operations: [operation, operation, { ...operation, algorithm: null }]
  };
  const bom = toCbom(report);
  assert.equal(bom.specVersion, '1.6');
  assert.equal(bom.components.length, 1);
  assert.equal(bom.components[0].cryptoProperties.algorithmProperties.primitive, 'kem');
  assert.equal(bom.components[0].properties[2].value, '2');
  assert.equal(bom.properties.find(p => p.name === 'cryptobridge:unresolved-operations').value, '1');
  assert.ok(!JSON.stringify(bom).includes('private.js'));
  assert.deepEqual(toCbom(report), bom);
});

test('ambiguous algorithm families are not assigned a guessed primitive', () => {
  const bom = toCbom({ schemaVersion: '1.1', operations: [
    { file: 'keys.js', algorithm: 'P-256', confidence: 'static-call' }
  ] });
  assert.deepEqual(bom.components[0].cryptoProperties.algorithmProperties, { curve: 'secp256r1' });
});
