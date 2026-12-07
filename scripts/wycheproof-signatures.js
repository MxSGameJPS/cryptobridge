import { readFile } from 'node:fs/promises';
import { createPublicKey } from 'node:crypto';
import { join } from 'node:path';
import assert from 'node:assert/strict';
import { createBridge } from '../packages/bridge/index.js';

const directory = process.argv[2];
if (!directory) throw new Error('Expected verified Wycheproof vector directory');
const results = [];
for (const [name, suite, expectedCount] of [
  ['ed25519_test.json', 'ed25519', 210],
  ['ecdsa_secp256r1_sha256_test.json', 'ecdsa-p256-sha256', 484]
]) {
  const data = JSON.parse(await readFile(join(directory, name), 'utf8'));
  assert.equal(data.numberOfTests, expectedCount);
  const bridge = createBridge({ allowedSuites: [suite] });
  const counts = { valid: 0, invalid: 0, acceptable: 0, acceptableAccepted: 0, acceptableRejected: 0 };
  const failures = [];
  const ids = new Set();
  for (const group of data.testGroups) {
    for (const vector of group.tests) {
      assert.ok(!ids.has(vector.tcId));
      ids.add(vector.tcId);
      assert.ok(['valid', 'invalid', 'acceptable'].includes(vector.result));
      for (const hex of [group.publicKeyDer, vector.msg, vector.sig]) {
        assert.equal(typeof hex, 'string');
        assert.match(hex, /^(?:[0-9a-f]{2})*$/i);
      }
      let accepted = false;
      let rejectedByException = false;
      try {
        const key = createPublicKey({ key: Buffer.from(group.publicKeyDer, 'hex'), format: 'der', type: 'spki' });
        accepted = bridge.verify(suite, key, Buffer.from(vector.msg, 'hex'), Buffer.from(vector.sig, 'hex'));
      } catch {
        rejectedByException = true;
      }
      counts[vector.result]++;
      if (vector.result === 'acceptable') counts[accepted ? 'acceptableAccepted' : 'acceptableRejected']++;
      else if (accepted !== (vector.result === 'valid')) failures.push({ tcId: vector.tcId, expected: vector.result, accepted, rejectedByException });
    }
  }
  assert.equal(ids.size, expectedCount);
  results.push({ suite, cases: ids.size, ...counts, failures });
}
console.log(JSON.stringify({ node: process.version, openssl: process.versions.openssl, results }, null, 2));
assert.ok(results.every(item => item.failures.length === 0), 'Wycheproof valid/invalid expectation mismatch');
