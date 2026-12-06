import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { createBridge } from '../packages/bridge/index.js';

const bridge = createBridge({ allowedSuites: ['ml-dsa-65', 'ml-kem-768'] });
const [directory, referenceDirectory] = process.argv.slice(2);
if (!directory || !referenceDirectory) throw new Error('Supply fixture and reference package directories');
const load = name => import(pathToFileURL(join(resolve(referenceDirectory), name)).href);
const { ml_dsa65 } = await load('ml-dsa.js');
const { ml_kem768 } = await load('ml-kem.js');

function hex(value, length) {
  assert.equal(typeof value, 'string');
  assert.match(value, /^(?:[0-9a-fA-F]{2})*$/);
  if (length !== undefined) assert.equal(value.length, length * 2);
  return Buffer.from(value, 'hex');
}

const fixtureDigests = new Map([
  ['ML-DSA-sigVer-FIPS204', '47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437'],
  ['ML-KEM-encapDecap-FIPS203', 'a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f']
]);

async function groups(name) {
  const bytes = await readFile(join(directory, name + '.json'));
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  assert.equal(sha256, fixtureDigests.get(name), 'Fixture digest mismatch: ' + name);
  const json = JSON.parse(bytes);
  const data = Array.isArray(json) ? json.find(item => Array.isArray(item.testGroups)) : json;
  assert.ok(data?.testGroups);
  return { groups: data.testGroups, sha256 };
}

const dsa = await groups('ML-DSA-sigVer-FIPS204');
const signatures = dsa.groups.filter(group => group.parameterSet === 'ML-DSA-65' &&
  group.testType === 'AFT' && group.signatureInterface === 'external' &&
  group.preHash === 'pure' && group.externalMu === false).flatMap(group => group.tests);
assert.equal(signatures.length, 15);
let accepted = 0, rejected = 0;
for (const vector of signatures) {
  assert.equal(typeof vector.testPassed, 'boolean');
  const raw = hex(vector.pk, 1952);
  const key = createPublicKey({ key: raw, format: 'raw-public', asymmetricKeyType: 'ml-dsa-65' });
  const message = hex(vector.message);
  const signature = hex(vector.signature, 3309);
  const context = hex(vector.context);
  assert.ok(context.length <= 255);
  assert.equal(bridge.verify('ml-dsa-65', key, message, signature, context), vector.testPassed, 'Native sigVer tcId ' + vector.tcId);
  assert.equal(ml_dsa65.verify(signature, message, raw, { context }), vector.testPassed, 'Reference sigVer tcId ' + vector.tcId);
  if (vector.testPassed) accepted++;
  else rejected++;
}
assert.ok(accepted && rejected);

const kem = await groups('ML-KEM-encapDecap-FIPS203');
const encap = kem.groups.filter(group => group.parameterSet === 'ML-KEM-768' &&
  group.testType === 'AFT' && group.function === 'encapsulation').flatMap(group => group.tests);
const decap = kem.groups.filter(group => group.parameterSet === 'ML-KEM-768' &&
  group.testType === 'VAL' && group.function === 'decapsulation').flatMap(group => group.tests);
assert.equal(encap.length, 25);
assert.equal(decap.length, 10);
for (const vector of encap) {
  const result = ml_kem768.encapsulate(hex(vector.ek, 1184), hex(vector.m, 32));
  try {
    assert.deepEqual(Buffer.from(result.cipherText), hex(vector.c, 1088), 'Reference encapsulation tcId ' + vector.tcId);
    assert.ok(Buffer.from(result.sharedSecret).equals(hex(vector.k, 32)), 'Reference shared secret tcId ' + vector.tcId);
  } finally {
    result.sharedSecret.fill(0);
  }
}
for (const vector of decap) {
  const secret = hex(vector.dk, 2400);
  const ciphertext = hex(vector.c, 1088);
  const expected = hex(vector.k, 32);
  let result, native, encodedKey;
  try {
    result = ml_kem768.decapsulate(ciphertext, secret);
    assert.ok(expected.equals(result), 'Reference decapsulation tcId ' + vector.tcId);
    encodedKey = Buffer.concat([Buffer.from('30820978020100300b06096086480165030404020482096404820960', 'hex'), secret]);
    const key = createPrivateKey({ key: encodedKey, format: 'der', type: 'pkcs8' });
    native = bridge.decapsulate('ml-kem-768', key, ciphertext);
    assert.ok(expected.equals(native), 'Native decapsulation tcId ' + vector.tcId);
  } finally {
    secret.fill(0);
    expected.fill(0);
    encodedKey?.fill(0);
    result?.fill(0);
    native?.fill(0);
  }
}

console.log(JSON.stringify({ runtime: process.version, openssl: process.versions.openssl, results: [
  { suite: 'ml-dsa-65', operation: 'pure external signature verification', backends: ['node-crypto', 'noble'], cases: signatures.length, accepted, rejected, sha256: dsa.sha256 },
  { suite: 'ml-kem-768', operation: 'deterministic encapsulation and decapsulation', encapsulationBackends: ['noble'], decapsulationBackends: ['node-crypto', 'noble'], encapsulationCases: encap.length, decapsulationCases: decap.length, sha256: kem.sha256 }
]}, null, 2));
