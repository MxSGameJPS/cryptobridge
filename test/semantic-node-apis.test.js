import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { evaluate } from '../packages/policy/index.js';
import { toCbom } from '../packages/reports/cbom.js';

function operations(source) {
  const result = analyzeSource('native.mjs', "import * as c from 'node:crypto';\n" + source);
  assert.equal(result.status, 'parsed');
  return result.operations;
}

test('review CB-02 detects legacy and modern cipher families without equating DES and 3DES', () => {
  const result = operations([
    "c.createCipheriv('des-ede3-cbc', k, iv);",
    "c.createCipheriv('aes-128-ecb', k, null);",
    "c.createCipheriv('rc4', k, '');",
    "c.createDecipheriv('aes-256-gcm', k, iv);",
    "c.createCipheriv('des-cbc', k, iv);",
    "c.createCipheriv('bf-cbc', k, iv);",
    "c.createCipheriv('chacha20-poly1305', k, iv);",
    "c.createCipheriv('unrecognized', k, iv);"
  ].join('\n'));
  assert.deepEqual(result.map(x => x.algorithm), [
    '3DES', 'AES-ECB', 'RC4', 'AES-GCM', 'DES', 'Blowfish', 'ChaCha20-Poly1305', null
  ]);
  const checked = evaluate(result);
  assert.ok(checked.slice(0, -1).every(x => x.status !== 'unknown'));
  const bom = toCbom({ schemaVersion: '1.1', operations: result });
  assert.equal(bom.components.length, 7);
  assert.equal(bom.components.find(x => x.name === '3DES').cryptoProperties.algorithmProperties.primitive, 'block-cipher');
});

test('review CB-02 distinguishes key derivation and its digest evidence', () => {
  const result = operations([
    "c.pbkdf2Sync(pw, salt, 1, 16, 'md5');",
    "c.pbkdf2(pw, salt, 10, 32, 'sha256', cb);",
    "c.hkdfSync('sha512', k, salt, info, 32);",
    "c.scryptSync(pw, salt, 32);"
  ].join('\n'));
  assert.deepEqual(result.map(x => x.algorithm), ['PBKDF2', 'MD5', 'PBKDF2', 'SHA-256', 'HKDF', 'SHA-512', 'scrypt']);
  assert.ok(result.every(x => x.purpose === 'key-derivation'));
});

test('review CB-02 detects signature digests and curve names', () => {
  const result = operations([
    "c.sign('sha1', msg, key);",
    "c.verify('sha256', msg, key, signature);",
    "c.createSign('RSA-SHA1');",
    "c.generateKeyPairSync('dsa', { modulusLength: 1024 });",
    "c.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });",
    "c.createECDH('secp521r1');"
  ].join('\n'));
  assert.deepEqual(result.map(x => x.algorithm), ['SHA-1', 'SHA-256', 'SHA-1', 'DSA', 'P-384', 'P-521']);
});

test('review CB-02 retains key-dependent operations without guessing algorithms', () => {
  const result = operations([
    "c.publicEncrypt(key, msg);",
    "c.privateDecrypt(key, msg);",
    "c.sign(null, msg, key);",
    "c.createDiffieHellman(512);",
    "c.diffieHellman(options);",
    "c.encapsulate(key);",
    "c.decapsulate(key, ciphertext);"
  ].join('\n'));
  assert.equal(result.length, 7);
  assert.ok(result.every(x => x.algorithm === null));
  assert.deepEqual(result.map(x => x.purpose), ['encryption', 'decryption', 'signature', 'key-agreement', 'key-agreement', 'encapsulation', 'decapsulation']);
});

test('does not assign unrelated families to a digest or cipher argument', () => {
  const result = operations("c.createHash('ed25519'); c.createCipheriv('sha256', k, iv); c.pbkdf2Sync(p,s,1,16,'pbkdf2');");
  assert.deepEqual(result.map(x => x.algorithm), [null, null, 'PBKDF2', null]);
});
