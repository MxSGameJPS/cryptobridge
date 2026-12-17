import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { checkArchives, verifySignedBytes } from '../scripts/public-release-manifest.js';
import { publicKeyFingerprint } from '../scripts/verify-release-manifest.js';

const bytes = Buffer.from('synthetic archive');
const asset = {filename:'fixture-0.1.0.tgz',size:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex'),sha512Integrity:'sha512-'+createHash('sha512').update(bytes).digest('base64')};
test('public archive verification checks exact size and both digests', () => {
  checkArchives([asset], () => bytes);
  assert.throws(() => checkArchives([asset], () => Buffer.from('x')), /size/);
  assert.throws(() => checkArchives([asset], () => Buffer.alloc(bytes.length)), /SHA-256/);
  assert.throws(() => checkArchives([{...asset,sha512Integrity:'sha512-invalid'}], () => bytes), /SHA-512/);
  assert.throws(() => checkArchives([{...asset,filename:'../outside.tgz'}], () => bytes));
});
test('public manifest rejects changed bytes, untrusted identity and invalid signatures', () => {
  const {privateKey, publicKey} = generateKeyPairSync('ed25519');
  const pem = publicKey.export({type:'spki',format:'pem'});
  const fp = publicKeyFingerprint(pem);
  const sig = sign(null, bytes, privateKey);
  verifySignedBytes(bytes, sig, pem, fp, bytes);
  assert.throws(() => verifySignedBytes(Buffer.from('changed'), sig, pem, fp, bytes), /manifest/);
  assert.throws(() => verifySignedBytes(bytes, sig, pem, '0'.repeat(64), bytes), /identity/);
  assert.throws(() => verifySignedBytes(bytes, Buffer.alloc(64), pem, fp, bytes), /signature/);
  assert.throws(() => verifySignedBytes(bytes, Buffer.alloc(63), pem, fp, bytes), /size/);
});
