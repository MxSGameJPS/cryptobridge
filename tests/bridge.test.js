import test from 'node:test';
import assert from 'node:assert/strict';
import { createBridge } from '../packages/bridge/index.js';
import { laboratory, summarize } from '../packages/laboratory/index.js';

test('signature suite is explicit and keys cannot silently cross suites', () => {
  const bridge = createBridge({ allowedSuites: ['ed25519', 'ecdsa-p256-sha256'] });
  const pair = bridge.generate('ed25519');
  const message = Buffer.from('fixture');
  const signature = bridge.sign('ed25519', pair.privateKey, message);
  assert.equal(bridge.verify('ed25519', pair.publicKey, message, signature), true);
  assert.equal(bridge.verify('ed25519', pair.publicKey, Buffer.from('changed'), signature), false);
  assert.throws(() => bridge.sign('ecdsa-p256-sha256', pair.privateKey, message), /Key does not match/);
  assert.throws(() => bridge.generate('ml-dsa-65'), /not authorized/);
  assert.throws(() => createBridge(), /allowlist/);
});

test('a signature suite cannot be used for encapsulation', () => {
  const bridge = createBridge({ allowedSuites: ['ed25519'] });
  assert.throws(() => bridge.encapsulate('ed25519', null), /not authorized/);
});

test('native laboratory checks classical and supported post-quantum round trips', () => {
  const report = laboratory(2);
  for (const id of ['ed25519', 'ecdsa-p256-sha256']) {
    assert.equal(report.results.find(item => item.id === id).status, 'passed', id);
  }
  for (const result of report.results.filter(item => item.status === 'passed')) {
    assert.deepEqual(result.negativeChecks, { attempted: 3, passed: 3 }, result.id);
  }
  if (Number(process.versions.node.split('.')[0]) === 24) {
    for (const id of ['ml-dsa-65', 'ml-kem-768']) {
      assert.equal(report.results.find(item => item.id === id).status, 'passed', id);
    }
  }
});

test('laboratory summary reports median and nearest-rank percentile', () => {
  assert.deepEqual(summarize([4, 1, 3, 2]), { count: 4, min: 1, median: 2.5, p95: 4, max: 4, mean: 2.5 });
  assert.throws(() => summarize([]), /timing samples/);
});

test('ML-KEM altered ciphertext does not produce the original shared key', {
  skip: Number(process.versions.node.split('.')[0]) !== 24
}, () => {
  const bridge = createBridge({ allowedSuites: ['ml-kem-768'] });
  const pair = bridge.generate('ml-kem-768');
  const { sharedKey, ciphertext } = bridge.encapsulate('ml-kem-768', pair.publicKey);
  const altered = Buffer.from(ciphertext);
  altered[0] ^= 1;
  let received;
  try {
    received = bridge.decapsulate('ml-kem-768', pair.privateKey, altered);
    assert.notDeepEqual(received, sharedKey);
  } finally {
    sharedKey.fill(0);
    received?.fill(0);
  }
});

test('ML-DSA context binds signatures to the specified purpose', {
  skip: Number(process.versions.node.split('.')[0]) !== 24
}, () => {
  const bridge = createBridge({ allowedSuites: ['ml-dsa-65'] });
  const pair = bridge.generate('ml-dsa-65');
  const message = Buffer.from('fixture');
  const context = Buffer.from('invoice:v1');
  const signature = bridge.sign('ml-dsa-65', pair.privateKey, message, context);
  assert.equal(bridge.verify('ml-dsa-65', pair.publicKey, message, signature, context), true);
  assert.equal(bridge.verify('ml-dsa-65', pair.publicKey, message, signature, Buffer.from('receipt:v1')), false);
  assert.equal(bridge.verify('ml-dsa-65', pair.publicKey, message, signature), false);
  assert.throws(() => bridge.sign('ml-dsa-65', pair.privateKey, message, Buffer.alloc(256)), /255 bytes/);
});

test('unsupported signature context is rejected rather than ignored', () => {
  const bridge = createBridge({ allowedSuites: ['ed25519'] });
  const pair = bridge.generate('ed25519');
  assert.throws(() => bridge.sign('ed25519', pair.privateKey, Buffer.from('fixture'), Buffer.from('context')), /not supported/);
});

test('laboratory negative checks include warmup without adding timing samples', () => {
  const report = laboratory(1);
  for (const result of report.results) {
    if (result.status === 'unavailable-or-error') {
      assert.equal(result.negativeChecks, undefined);
      continue;
    }
    assert.equal(result.negativeChecks.attempted, 2);
    assert.equal(result.negativeChecks.passed, 2);
    for (const stats of Object.values(result.timingsMs)) assert.equal(stats.count, 1);
  }
  assert.match(report.note, /implicit rejection/);
});
