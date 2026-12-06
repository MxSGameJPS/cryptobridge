import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const revision = '975de31eb83d87039ec88934fdc47d8c312b892d';
const fixtureDigests = new Map([
  ['ML-DSA-keyGen-FIPS204', 'e67ee6540d40e11506c3c4e3b1f79fc1cefcd49820db99fc61f87cc8ba463baf'],
  ['ML-KEM-keyGen-FIPS203', 'd7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b']
]);
const directory = process.argv[2];
const referenceDirectory = process.argv[3];
if (!directory || !referenceDirectory) throw new Error('Supply the NIST fixture and isolated reference package directories');
const load = name => import(pathToFileURL(join(resolve(referenceDirectory), name)).href);
const { ml_dsa65 } = await load('ml-dsa.js');
const { ml_kem768 } = await load('ml-kem.js');

function hex(value, length) {
  assert.equal(typeof value, 'string');
  assert.match(value, /^[a-fA-F0-9]+$/);
  assert.equal(value.length, length * 2);
  return Buffer.from(value, 'hex');
}

async function vectors(name, parameterSet) {
  const bytes = await readFile(join(directory, name + '.json'));
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  assert.equal(sha256, fixtureDigests.get(name), 'Fixture digest mismatch: ' + name);
  const json = JSON.parse(bytes);
  const data = Array.isArray(json) ? json.find(item => Array.isArray(item.testGroups)) : json;
  assert.ok(data?.testGroups);
  const tests = data.testGroups.filter(group => group.parameterSet === parameterSet && group.testType === 'AFT')
    .flatMap(group => group.tests);
  assert.ok(tests.length >= 25, 'Expected at least 25 known-answer cases for ' + parameterSet);
  return { tests, sha256 };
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
    let reference, nativeSeed;
    try {
      const privateKey = createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: suite.id });
      const publicKey = createPublicKey(privateKey).export({ format: 'raw-public' });
      assert.ok(publicKey.equals(hex(vector.pk ?? vector.ek, suite.publicBytes)), 'Public key mismatch, tcId ' + vector.tcId);
      nativeSeed = privateKey.export({ format: 'raw-seed' });
      assert.ok(nativeSeed.equals(seed), 'Native seed mismatch, tcId ' + vector.tcId);
      reference = (suite.id === 'ml-dsa-65' ? ml_dsa65 : ml_kem768).keygen(seed);
      assert.ok(Buffer.from(reference.publicKey).equals(publicKey), 'Reference public key mismatch, tcId ' + vector.tcId);
      assert.ok(Buffer.from(reference.secretKey).equals(hex(vector.sk ?? vector.dk, suite.privateBytes)), 'Reference expanded private key mismatch, tcId ' + vector.tcId);
      passed++;
    } finally {
      seed.fill(0);
      nativeSeed?.fill(0);
      reference?.secretKey.fill(0);
    }
  }
  results.push({ suite: suite.id, cases: tests.length, passed, nativeChecks: ['public-key', 'seed-roundtrip'], referenceChecks: ['public-key', 'expanded-private-key'], fixture: suite.name, sha256 });
}
console.log(JSON.stringify({ source: 'usnistgov/ACVP-Server', revision, runtime: process.version, openssl: process.versions.openssl, results }, null, 2));
