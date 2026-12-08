import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { createWebCryptoBridge } from '../packages/bridge/webcrypto.js';

const message = new TextEncoder().encode('CryptoBridge Web Crypto');
const suites = [
  ['ed25519', 'ed25519', { name: 'Ed25519' }, null],
  ['ecdsa-p256-sha256', 'ec', { name: 'ECDSA', namedCurve: 'P-256' }, 'sha256']
];

for (const [id, nativeType, algorithm, digest] of suites) {
  test(id + ' uses native Web Crypto with non-extractable generated private keys', async () => {
    const bridge = createWebCryptoBridge({ allowedSuites: [id] });
    const { privateKey, publicKey } = await bridge.generate(id);
    assert.equal(privateKey.extractable, false);
    await assert.rejects(globalThis.crypto.subtle.exportKey('pkcs8', privateKey));
    const signature = await bridge.sign(id, privateKey, message);
    assert.equal(signature.length, 64);
    assert.equal(await bridge.verify(id, publicKey, message, signature), true);
    const changed = message.slice(); changed[0] ^= 1;
    assert.equal(await bridge.verify(id, publicKey, changed, signature), false);
    assert.equal(await bridge.verify(id, publicKey, message, signature.subarray(1)), false);
    assert.equal(await bridge.verify(id, publicKey, message, new Uint8Array()), false);
    await assert.rejects(bridge.sign(id, publicKey, message), /Key does not match/);
    await assert.rejects(bridge.verify(id, privateKey, message, signature), /Key does not match/);
    await assert.rejects(bridge.sign(id, privateKey, 'message'), /Expected byte data/);
    await assert.rejects(bridge.sign(id, privateKey, message, { lowS: true }), /options/);
    await assert.rejects(bridge.verify(id, publicKey, message, signature, {}), /options/);
  });

  test(id + ' interoperates in both directions with Node crypto signatures', async () => {
    const bridge = createWebCryptoBridge({ allowedSuites: [id] });
    const { privateKey, publicKey } = await bridge.generate(id);
    const spki = await globalThis.crypto.subtle.exportKey('spki', publicKey);
    const nativePublic = crypto.createPublicKey({ key: Buffer.from(spki), format: 'der', type: 'spki' });
    const webSignature = await bridge.sign(id, privateKey, message);
    assert.equal(crypto.verify(digest, message, { key: nativePublic, dsaEncoding: 'ieee-p1363' }, webSignature), true);
    const native = crypto.generateKeyPairSync(nativeType, nativeType === 'ec' ? { namedCurve: 'prime256v1' } : {});
    const nativeSignature = crypto.sign(digest, message, { key: native.privateKey, dsaEncoding: 'ieee-p1363' });
    const webPublic = await globalThis.crypto.subtle.importKey('spki', native.publicKey.export({ format: 'der', type: 'spki' }), algorithm, true, ['verify']);
    assert.equal(await bridge.verify(id, webPublic, message, nativeSignature), true);
    assert.equal(await bridge.verify(id, publicKey, message, nativeSignature), false);
  });
}

test('Web Crypto bridge rejects unknown, disabled and duplicate suites and wrong curves', async () => {
  for (const allowedSuites of [undefined, [], Array(1), ['ml-kem-768'], ['ed25519', 'ed25519'], ['unknown']]) {
    assert.throws(() => createWebCryptoBridge({ allowedSuites }), /allowlist/);
  }
  const allowedSuites = ['ecdsa-p256-sha256'];
  const bridge = createWebCryptoBridge({ allowedSuites });
  allowedSuites[0] = 'ed25519';
  await assert.rejects(bridge.generate('ed25519'), /not authorized/);
  const wrong = await globalThis.crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, false, ['sign', 'verify']);
  await assert.rejects(bridge.sign('ecdsa-p256-sha256', wrong.privateKey, message), /Key does not match/);
  assert.equal(Object.isFrozen(bridge), true);
  assert.equal('encapsulate' in bridge, false);
});
