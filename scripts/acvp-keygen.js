import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

const revision = '975de31eb83d87039ec88934fdc47d8c312b892d';
const directory = process.argv[2];
if (!directory) throw new Error('Supply the directory containing the pinned NIST ACVP fixtures');

function hex(value, length) {
  assert.equal(typeof value, 'string');
  assert.match(value, /^[a-fA-F0-9]+$/);
  assert.equal(value.length, length * 2);
  return Buffer.from(value, 'hex');
}

async function vectors(name, parameterSet) {
  const bytes = await readFile(join(directory, name + '.json'));
  const json = JSON.parse(bytes);
  const data = Array.isArray(json) ? json.find(item => Array.isArray(item.testGroups)) : json;
  assert.ok(data?.testGroups);
  const tests = data.testGroups.filter(group => group.parameterSet === parameterSet && group.testType === 'AFT')
    .flatMap(group => group.tests);
  assert.ok(tests.length >= 25, 'Expected at least 25 known-answer cases for ' + parameterSet);
  return { tests, sha256: createHash('sha256').update(bytes).digest('hex') };
}

const results = [];
for (const suite of [
  { id: 'ml-dsa-65', parameterSet: 'ML-DSA-65', name: 'ML-DSA-keyGen-FIPS204', publicBytes: 1952, privateBytes: 4032 },
  { id: 'ml-kem-768', parameterSet: 'ML-KEM-768', name: 'ML-KEM-keyGen-FIPS203', publicBytes: 1184, privateBytes: 2400 }
]) {
  const { tests, sha256 } = await vectors(suite.name, suite.parameterSet);
  let passed = 0;
  for (const vector of tests) {
    const seed = suite.id === 'ml-dsa-65' ? hex(vector.seed, 32)
      : Buffer.concat([hex(vector.d, 32), hex(vector.z, 32)]);
    let expanded;
    try {
      const privateKey = createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: suite.id });
      const publicKey = createPublicKey(privateKey).export({ format: 'raw-public' });
      assert.ok(publicKey.equals(hex(vector.pk ?? vector.ek, suite.publicBytes)), 'Public key mismatch, tcId ' + vector.tcId);
      expanded = privateKey.export({ format: 'raw-private' });
      assert.ok(expanded.equals(hex(vector.sk ?? vector.dk, suite.privateBytes)), 'Private key mismatch, tcId ' + vector.tcId);
      passed++;
    } finally {
      seed.fill(0);
      expanded?.fill(0);
    }
  }
  results.push({ suite: suite.id, cases: tests.length, passed, fixture: suite.name, sha256 });
}
console.log(JSON.stringify({ source: 'usnistgov/ACVP-Server', revision, runtime: process.version, openssl: process.versions.openssl, results }, null, 2));
