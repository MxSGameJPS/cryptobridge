import { test } from 'node:test';
import assert from 'node:assert/strict';
import { observeNativeGeneration } from '../reference/browser/generation.js';

test('native generation observations retain every failed attempt and distinguish contract failures', async () => {
  const calls = [];
  const subtle = {
    async generateKey(algorithm, extractable, usages) {
      calls.push(algorithm.name);
      assert.equal(extractable, false);
      assert.deepEqual(usages, ['sign', 'verify']);
      if (calls.length === 1) throw new DOMException('private diagnostic', 'OperationError');
      const key = (type, usage, extractable) => ({ type, usages: [usage], extractable, algorithm });
      return { privateKey: key('private', 'sign', calls.length === 4),
        publicKey: key('public', 'verify', true) };
    }
  };
  const result = await observeNativeGeneration(subtle, 3);
  assert.deepEqual(calls, ['Ed25519', 'ECDSA', 'Ed25519', 'ECDSA', 'Ed25519', 'ECDSA']);
  assert.deepEqual(result, [
    { id: 'ed25519', total: 3, passed: 2, failures: [{ index: 0, stage: 'native', error: 'OperationError' }] },
    { id: 'ecdsa-p256-sha256', total: 3, passed: 2, failures: [{ index: 1, stage: 'key-contract', error: 'KeyContractMismatch' }] }
  ]);
  assert.ok(!JSON.stringify(result).includes('private diagnostic'));
});

test('native generation diagnostic bounds sampling and sanitizes unrecognized errors', async () => {
  let calls = 0;
  const subtle = { generateKey() { calls++; throw { name: 'secret', message: 'secret' }; } };
  for (const count of [0, -1, 129, 1.5, NaN]) await assert.rejects(observeNativeGeneration(subtle, count), RangeError);
  assert.equal(calls, 0);
  const result = await observeNativeGeneration(subtle, 1);
  assert.equal(calls, 2);
  assert.ok(result.every(row => row.passed === 0 && row.failures[0].error === 'OtherError'));
  assert.ok(!JSON.stringify(result).includes('secret'));
});

test('native generation diagnostic observes real Node Web Crypto without exporting keys', async () => {
  const result = await observeNativeGeneration(globalThis.crypto.subtle, 2);
  assert.deepEqual(result, [
    { id: 'ed25519', total: 2, passed: 2, failures: [] },
    { id: 'ecdsa-p256-sha256', total: 2, passed: 2, failures: [] }
  ]);
});
