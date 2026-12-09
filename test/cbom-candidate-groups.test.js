import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';

function operation(families, extra = {}) {
  return { file: 'private/source.js', confidence: 'static-call', algorithm: null,
    purpose: 'signature', possibleAlgorithms: families, possibleAlgorithmsIncomplete: true, ...extra };
}

function report(operations) {
  return { schemaVersion: '1.1', operations };
}

function properties(bom) {
  return Object.fromEntries(bom.properties.map(item => [item.name, item.value]));
}

test('CBOM preserves candidate sets, purpose, role and uncertainty without creating assets', () => {
  const operations = [
    operation(['ML-DSA','Ed25519','ML-DSA']),
    operation(['Ed25519','ML-DSA']),
    operation(['Ed25519','ML-DSA'], { possibleAlgorithmsIncomplete: false }),
    operation(['Ed25519','ML-DSA'], { algorithmRole: 'allowlist' }),
    operation(['Ed25519','ML-DSA'], { purpose: 'verification' }),
    operation(['P-256']),
    operation([])
  ];
  const bom = toCbom(report(operations));
  const props = properties(bom);
  const groups = JSON.parse(props['cryptobridge:candidate-groups']);
  assert.equal(groups.length, 5);
  assert.equal(groups.reduce((sum, group) => sum + group.count, 0), 6);
  assert.deepEqual(groups.find(group => group.count === 2), {
    purpose: 'signature', role: 'operation', possibleAlgorithms: ['Ed25519','ML-DSA'], incomplete: true, count: 2
  });
  assert.ok(groups.some(group => group.role === 'allowlist'));
  assert.ok(groups.some(group => !group.incomplete));
  assert.ok(groups.some(group => group.purpose === 'verification'));
  assert.equal(props['cryptobridge:unresolved-operations'], '7');
  assert.deepEqual(bom.components, []);
  assert.deepEqual(toCbom(report([...operations].reverse())), bom);
  assert.ok(!JSON.stringify(bom).includes('private/source.js'));
  assert.ok(!toCbomXml(report(operations)).includes('private/source.js'));
  assert.ok(toCbomXml(report(operations)).includes('cryptobridge:candidate-groups'));
});

test('CBOM candidate detail limits omit whole groups deterministically but preserve aggregate counts', () => {
  for (const operations of [
    Array.from({ length: 257 }, (_, i) => operation(['family-' + i])),
    [operation(Array.from({ length: 33 }, (_, i) => 'family-' + i))]
  ]) {
    const bom = toCbom(report(operations));
    const props = properties(bom);
    assert.equal(props['cryptobridge:candidate-groups'], undefined);
    assert.equal(props['cryptobridge:candidate-group-detail'], 'omitted: group or family limit exceeded');
    assert.equal(props['cryptobridge:unresolved-operations'], String(operations.length));
    assert.equal(Object.keys(JSON.parse(props['cryptobridge:possible-algorithm-counts'])).length,
      operations.length === 1 ? 33 : 257);
    assert.deepEqual(toCbom(report([...operations].reverse())), bom);
    assert.deepEqual(bom.components, []);
  }
});
