import assert from 'node:assert/strict';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createBridge } from '../packages/bridge/index.js';

const directory = process.argv[2];
if (!directory) throw new Error('Supply the isolated noble package directory');
const load = name => import(pathToFileURL(join(resolve(directory), name)).href);
const { ml_dsa65 } = await load('ml-dsa.js');
const { ml_kem768 } = await load('ml-kem.js');

const bridge = createBridge({ allowedSuites: ['ml-dsa-65', 'ml-kem-768'] });
const message = Buffer.from('CryptoBridge interoperability fixture');

const dsa = bridge.generate('ml-dsa-65');
const dsaSeed = dsa.privateKey.export({ format: 'raw-seed' });
const nobleDsa = ml_dsa65.keygen(dsaSeed);
try {
  assert.deepEqual(Buffer.from(nobleDsa.publicKey), dsa.publicKey.export({ format: 'raw-public' }));
  const nativeSignature = bridge.sign('ml-dsa-65', dsa.privateKey, message);
  assert.equal(ml_dsa65.verify(nativeSignature, message, nobleDsa.publicKey), true);
  const nobleSignature = ml_dsa65.sign(message, nobleDsa.secretKey);
  assert.equal(bridge.verify('ml-dsa-65', dsa.publicKey, message, nobleSignature), true);
  const changed = Buffer.from(message);
  changed[0] ^= 1;
  assert.equal(ml_dsa65.verify(nativeSignature, changed, nobleDsa.publicKey), false);
  assert.equal(bridge.verify('ml-dsa-65', dsa.publicKey, changed, nobleSignature), false);
  for (const context of [Buffer.alloc(0), Buffer.from([0x80]), Buffer.alloc(255, 0xa5)]) {
    const wrongContext = context.length ? Buffer.from(context) : Buffer.from([1]);
    if (context.length) wrongContext[0] ^= 1;
    const nativeContextSignature = bridge.sign('ml-dsa-65', dsa.privateKey, message, context);
    const nobleContextSignature = ml_dsa65.sign(message, nobleDsa.secretKey, { context });
    assert.equal(ml_dsa65.verify(nativeContextSignature, message, nobleDsa.publicKey, { context }), true);
    assert.equal(bridge.verify('ml-dsa-65', dsa.publicKey, message, nobleContextSignature, context), true);
    assert.equal(ml_dsa65.verify(nativeContextSignature, message, nobleDsa.publicKey, { context: wrongContext }), false);
    assert.equal(bridge.verify('ml-dsa-65', dsa.publicKey, message, nobleContextSignature, wrongContext), false);
  }
} finally {
  dsaSeed.fill(0);
  nobleDsa.secretKey.fill(0);
}

const kem = bridge.generate('ml-kem-768');
const kemSeed = kem.privateKey.export({ format: 'raw-seed' });
const nobleKem = ml_kem768.keygen(kemSeed);
let native, noble, nativeDecoded, nobleDecoded;
try {
  assert.deepEqual(Buffer.from(nobleKem.publicKey), kem.publicKey.export({ format: 'raw-public' }));
  native = bridge.encapsulate('ml-kem-768', kem.publicKey);
  nobleDecoded = ml_kem768.decapsulate(native.ciphertext, nobleKem.secretKey);
  assert.deepEqual(Buffer.from(nobleDecoded), native.sharedKey);
  noble = ml_kem768.encapsulate(nobleKem.publicKey);
  nativeDecoded = bridge.decapsulate('ml-kem-768', kem.privateKey, noble.cipherText);
  assert.deepEqual(nativeDecoded, Buffer.from(noble.sharedSecret));
  for (const offset of [0, Math.floor(native.ciphertext.length / 2), native.ciphertext.length - 1]) {
    const changed = Buffer.from(native.ciphertext);
    changed[offset] ^= 1;
    let nativeRejected, nobleRejected, repeated;
    try {
      nativeRejected = bridge.decapsulate('ml-kem-768', kem.privateKey, changed);
      nobleRejected = ml_kem768.decapsulate(changed, nobleKem.secretKey);
      repeated = bridge.decapsulate('ml-kem-768', kem.privateKey, changed);
      assert.equal(nativeRejected.length, 32);
      assert.equal(nobleRejected.length, 32);
      assert.deepEqual(nativeRejected, Buffer.from(nobleRejected));
      assert.deepEqual(nativeRejected, repeated);
      assert.notDeepEqual(nativeRejected, native.sharedKey);
    } finally {
      nativeRejected?.fill(0);
      nobleRejected?.fill(0);
      repeated?.fill(0);
    }
  }
} finally {
  kemSeed.fill(0);
  nobleKem.secretKey.fill(0);
  native?.sharedKey.fill(0);
  noble?.sharedSecret.fill(0);
  nativeDecoded?.fill(0);
  nobleDecoded?.fill(0);
}

console.log(JSON.stringify({ runtime: process.version, openssl: process.versions.openssl, results: [
  { suite: 'ml-dsa-65', status: 'passed', directions: ['native-to-noble', 'noble-to-native'], negativeMessage: true, contextLengths: [0, 1, 255], negativeContextCases: 6 },
  { suite: 'ml-kem-768', status: 'passed', directions: ['native-to-noble', 'noble-to-native'], implicitRejectionCases: 3 }
]}, null, 2));
