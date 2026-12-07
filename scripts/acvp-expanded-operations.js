import assert from 'node:assert/strict';
import { createHash, createPublicKey, createPrivateKey, verify, decapsulate } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [dir, reference] = process.argv.slice(2);
if (!dir || !reference) throw new Error('Expected vector and reference directories');
const load = name => import(pathToFileURL(join(resolve(reference), name)).href);
const dsa = await load('ml-dsa.js');
const kem = await load('ml-kem.js');
const results = [];

function hex(value, length) {
  assert.equal(typeof value, 'string');
  assert.match(value, /^(?:[a-f0-9]{2})*$/i);
  if (length !== undefined) assert.equal(value.length, length * 2);
  return Buffer.from(value, 'hex');
}
async function read(name, digest) {
  const bytes = await readFile(join(dir, name + '.json'));
  assert.equal(createHash('sha256').update(bytes).digest('hex'), digest);
  const data = JSON.parse(bytes);
  return (Array.isArray(data) ? data.find(x => x.testGroups) : data).testGroups;
}
const generation = await read('ML-DSA-sigGen-FIPS204', '72dcaf5f69853ca267ccd16af9cb40949786aca0fcfbf05d1ebeba132b93af22');
const verification = await read('ML-DSA-sigVer-FIPS204', '47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437');
const encapDecap = await read('ML-KEM-encapDecap-FIPS203', 'a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f');

function pure(groups, parameterSet) {
  return groups.filter(g => g.parameterSet === parameterSet && g.testType === 'AFT' &&
    g.signatureInterface === 'external' && g.preHash === 'pure' && g.externalMu === false);
}

for (const [set, pkBytes, skBytes, sigBytes] of [[44,1312,2560,2420],[65,1952,4032,3309],[87,2592,4896,4627]]) {
  const suite = 'ml-dsa-' + set;
  const reference = dsa['ml_dsa' + set];
  const gen = pure(generation, suite.toUpperCase()).filter(g => g.deterministic === true).flatMap(g => g.tests);
  const ver = pure(verification, suite.toUpperCase()).flatMap(g => g.tests);
  assert.equal(gen.length, 15);
  assert.equal(ver.length, 15);
  for (const vector of gen) {
    assert.equal(vector.deferred, false);
    const secret = hex(vector.sk, skBytes);
    const raw = hex(vector.pk, pkBytes);
    const msg = hex(vector.message);
    const context = hex(vector.context);
    const expected = hex(vector.signature, sigBytes);
    try {
      const signature = reference.sign(msg, secret, { context, extraEntropy: false });
      assert.ok(expected.equals(signature), suite + ' deterministic sigGen tcId ' + vector.tcId);
      assert.equal(reference.verify(signature, msg, raw, { context }), true);
      const key = createPublicKey({ key: raw, format: 'raw-public', asymmetricKeyType: suite });
      assert.equal(verify(null, msg, { key, context }, expected), true);
    } finally { secret.fill(0); }
  }
  let valid = 0;
  for (const vector of ver) {
    const raw = hex(vector.pk, pkBytes);
    const msg = hex(vector.message);
    const signature = hex(vector.signature, sigBytes);
    const context = hex(vector.context);
    const key = createPublicKey({ key: raw, format: 'raw-public', asymmetricKeyType: suite });
    assert.equal(typeof vector.testPassed, 'boolean');
    assert.equal(verify(null, msg, { key, context }, signature), vector.testPassed, suite + ' native sigVer ' + vector.tcId);
    assert.equal(reference.verify(signature, msg, raw, { context }), vector.testPassed, suite + ' noble sigVer ' + vector.tcId);
    if (vector.testPassed) valid++;
  }
  results.push({ suite, deterministicSigGenReference: gen.length, generatedSignatureNativeVerification: gen.length,
    sigVerBoth: ver.length, valid, invalid: ver.length - valid });
}

function kemPrivateKey(secret, oid) {
  const length = n => Buffer.from([0x82, n >>> 8, n & 255]);
  return Buffer.concat([
    Buffer.from([0x30]), length(secret.length + 24),
    Buffer.from('020100300b06096086480165030404', 'hex'), Buffer.from([oid, 4]),
    length(secret.length + 4), Buffer.from([4]), length(secret.length), secret
  ]);
}

for (const [set, pkBytes, skBytes, cipherBytes, oid] of [[512,800,1632,768,1],[768,1184,2400,1088,2],[1024,1568,3168,1568,3]]) {
  const suite = 'ml-kem-' + set;
  const reference = kem['ml_kem' + set];
  const groups = encapDecap.filter(g => g.parameterSet === suite.toUpperCase());
  const enc = groups.filter(g => g.testType === 'AFT' && g.function === 'encapsulation').flatMap(g => g.tests);
  const dec = groups.filter(g => g.testType === 'VAL' && g.function === 'decapsulation').flatMap(g => g.tests);
  assert.equal(enc.length, 25);
  assert.equal(dec.length, 10);
  for (const vector of enc) {
    const result = reference.encapsulate(hex(vector.ek, pkBytes), hex(vector.m, 32));
    try {
      assert.ok(hex(vector.c, cipherBytes).equals(result.cipherText), suite + ' encap ' + vector.tcId);
      assert.ok(hex(vector.k, 32).equals(result.sharedSecret));
    } finally { result.sharedSecret.fill(0); }
  }
  for (const vector of dec) {
    const secret = hex(vector.dk, skBytes);
    const ciphertext = hex(vector.c, cipherBytes);
    const expected = hex(vector.k, 32);
    let encoded, native, noble;
    try {
      encoded = kemPrivateKey(secret, oid);
      const key = createPrivateKey({ key: encoded, format: 'der', type: 'pkcs8' });
      assert.equal(key.asymmetricKeyType, suite);
      native = decapsulate(key, ciphertext);
      noble = reference.decapsulate(ciphertext, secret);
      assert.ok(expected.equals(native), suite + ' native decap ' + vector.tcId);
      assert.ok(expected.equals(noble), suite + ' noble decap ' + vector.tcId);
    } finally { secret.fill(0); expected.fill(0); encoded?.fill(0); native?.fill(0); noble?.fill(0); }
  }
  results.push({ suite, deterministicEncapReference: enc.length, decapBoth: dec.length });
}
console.log(JSON.stringify({ runtime: process.version, openssl: process.versions.openssl,
  scope: 'native Node and Noble reference operations, not additional supported Bridge suites', results }, null, 2));
