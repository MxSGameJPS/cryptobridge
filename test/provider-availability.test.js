import { test } from 'node:test';
import assert from 'node:assert/strict';
import { capabilities } from '../packages/providers/index.js';
import { nodeProvider } from '../packages/providers/node.js';

test('CX-005 suite enumeration is conservative and explicit round trips report native availability', () => {
  const initial = capabilities();
  assert.deepEqual(initial.suites.map(suite => suite.id), nodeProvider.suites.map(suite => suite.id));
  assert.ok(initial.suites.every(suite => suite.operations.generate === 'unknown'));
  assert.ok(initial.suites.every(suite => suite.status !== 'available'));
  const observed = capabilities({ probeSuites: true });
  for (const suite of observed.suites) {
    assert.ok(Object.values(suite.operations).every(value => ['available', 'unavailable', 'unknown'].includes(value)));
    if (suite.id === 'ed25519' || suite.id === 'ecdsa-p256-sha256') assert.equal(suite.status, 'available');
    let generated = false;
    try { nodeProvider.generate(suite.id); generated = true; } catch {}
    assert.equal(suite.operations.generate === 'available', generated);
    if (generated && Number(process.versions.node.split('.')[0]) === 24) assert.equal(suite.status, 'available');
  }
  assert.ok(capabilities().suites.every(suite => suite.operations.generate === 'unknown'));
  assert.throws(() => capabilities({ probeSuites: 'true' }), TypeError);
  assert.throws(() => capabilities({ unknown: true }), TypeError);
});
