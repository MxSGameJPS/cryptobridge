import test from 'node:test';
import assert from 'node:assert/strict';
import { createBridge } from '../packages/bridge/index.js';
import { laboratory } from '../packages/laboratory/index.js';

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
  // CI targets Node 24, where these native algorithms are expected to be available.
  if (Number(process.versions.node.split('.')[0]) === 24) {
    for (const id of ['ml-dsa-65', 'ml-kem-768']) {
      assert.equal(report.results.find(item => item.id === id).status, 'passed', id);
    }
  }
});
