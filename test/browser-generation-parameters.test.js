import { test } from 'node:test';
import assert from 'node:assert/strict';
import { observeGenerationParameters } from '../reference/browser/generation-parameters.js';

test('native parameter experiment balances four arms and preserves native and contract failures', async () => {
  const calls = [];
  const subtle = { async generateKey(algorithm, extractable, usages) {
    calls.push([algorithm.name, extractable]);
    assert.deepEqual(usages, ['sign', 'verify']);
    if (calls.length === 1) throw Object.assign(new Error('private diagnostic'), { name: 'OperationError' });
    const key = (type, usage, value) => ({ type, algorithm, usages: [usage], extractable: value });
    return { privateKey: key('private', 'sign', calls.length === 2 ? false : extractable),
      publicKey: key('public', 'verify', true) };
  } };
  const rows = await observeGenerationParameters(2, subtle);
  assert.deepEqual(calls, [
    ['Ed25519', false], ['Ed25519', true], ['ECDSA', false], ['ECDSA', true],
    ['Ed25519', true], ['ECDSA', false], ['ECDSA', true], ['Ed25519', false]
  ]);
  assert.deepEqual(rows.map(row => row.passed), [1, 1, 2, 2]);
  assert.deepEqual(rows[0].failures, [{ index: 0, stage: 'native', error: 'OperationError' }]);
  assert.deepEqual(rows[1].failures, [{ index: 0, stage: 'key-contract', error: 'KeyContractMismatch' }]);
  assert.ok(!JSON.stringify(rows).includes('private diagnostic'));
  for (const count of [0, 257, 1.5]) await assert.rejects(observeGenerationParameters(count, subtle), RangeError);
});
