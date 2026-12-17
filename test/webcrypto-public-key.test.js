import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createWebCryptoBridge } from '../packages/bridge/webcrypto.js';

const message = new Uint8Array([1, 2, 3, 4]);
const cases = [
  ['ed25519', 'ed25519', {}, null],
  ['ecdsa-p256-sha256', 'ec', { namedCurve: 'prime256v1' }, 'sha256']
];

for (const [id, nativeId, options, digest] of cases) {
  test(id + ' canonical public SPKI crosses both native APIs', async () => {
    const bridge = createWebCryptoBridge({ allowedSuites: [id] });
    const pair = await bridge.generate(id);
    const encoded = await bridge.exportPublicKey(id, pair.publicKey);
    const imported = await bridge.importPublicKey(id, encoded);
    assert.equal(imported.type, 'public');
    assert.deepEqual(imported.usages, ['verify']);
    assert.equal(imported.extractable, true);
    assert.deepEqual(await bridge.exportPublicKey(id, imported), encoded);
    const signature = await bridge.sign(id, pair.privateKey, message);
    assert.equal(await bridge.verify(id, imported, message, signature), true);
    const nativePublic = createPublicKey({ key: Buffer.from(encoded), format: 'der', type: 'spki' });
    assert.equal(verify(digest, message, { key: nativePublic, dsaEncoding: 'ieee-p1363' }, signature), true);
    const native = generateKeyPairSync(nativeId, options);
    const spki = native.publicKey.export({ format: 'der', type: 'spki' });
    const nativeSignature = sign(digest, message, { key: native.privateKey, dsaEncoding: 'ieee-p1363' });
    const fromNative = await bridge.importPublicKey(id, spki);
    assert.equal(await bridge.verify(id, fromNative, message, nativeSignature), true);
    assert.equal(await bridge.verify(id, fromNative, message, signature), false);
  });

  test(id + ' rejects malformed, oversized and private key data', async () => {
    const bridge = createWebCryptoBridge({ allowedSuites: [id] });
    const pair = await bridge.generate(id);
    const encoded = await bridge.exportPublicKey(id, pair.publicKey);
    const privateData = generateKeyPairSync(nativeId, options).privateKey.export({ format: 'der', type: 'pkcs8' });
    const trailing = new Uint8Array(encoded.length + 1);
    trailing.set(encoded);
    try {
      for (const data of [encoded.slice(0, -1), trailing, privateData, new Uint8Array([0x30, 0x00])]) {
        await assert.rejects(bridge.importPublicKey(id, data), error => ['DataError', 'TypeError'].includes(error.name));
      }
    } finally { privateData.fill(0); }
    for (const data of [new Uint8Array(), new Uint8Array(1025)]) {
      await assert.rejects(bridge.importPublicKey(id, data), /SPKI size/);
    }
    await assert.rejects(bridge.importPublicKey(id, 'PEM'), /byte data/);
    await assert.rejects(bridge.exportPublicKey(id, pair.privateKey), /Key does not match/);
    const unexportable = await crypto.subtle.importKey('spki', encoded, pair.publicKey.algorithm, false, ['verify']);
    await assert.rejects(bridge.exportPublicKey(id, unexportable), /not extractable/);
  });
}

test('public exchange enforces authorized suites, key algorithm and curve', async () => {
  const bridge = createWebCryptoBridge({ allowedSuites: ['ed25519'] });
  const pair = await bridge.generate('ed25519');
  const spki = await bridge.exportPublicKey('ed25519', pair.publicKey);
  await assert.rejects(bridge.importPublicKey('ecdsa-p256-sha256', spki), /not authorized/);
  await assert.rejects(bridge.exportPublicKey('ecdsa-p256-sha256', pair.publicKey), /not authorized/);
  const ec = createWebCryptoBridge({ allowedSuites: ['ecdsa-p256-sha256'] });
  await assert.rejects(ec.importPublicKey('ecdsa-p256-sha256', spki), error => ['DataError', 'TypeError'].includes(error.name));
  await assert.rejects(ec.exportPublicKey('ecdsa-p256-sha256', pair.publicKey), /Key does not match/);
  const other = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, false, ['sign', 'verify']);
  const wrong = new Uint8Array(await crypto.subtle.exportKey('spki', other.publicKey));
  await assert.rejects(ec.importPublicKey('ecdsa-p256-sha256', wrong), error => ['DataError', 'TypeError'].includes(error.name));
  await assert.rejects(ec.exportPublicKey('ecdsa-p256-sha256', other.publicKey), /Key does not match/);
});

test('public import snapshots bytes before asynchronous native dispatch', async () => {
  const bridge = createWebCryptoBridge({ allowedSuites: ['ed25519'] });
  const pair = await bridge.generate('ed25519');
  const original = await bridge.exportPublicKey('ed25519', pair.publicKey);
  const mutable = original.slice();
  const pending = bridge.importPublicKey('ed25519', mutable);
  mutable.fill(0);
  assert.deepEqual(await bridge.exportPublicKey('ed25519', await pending), original);
});

test('canonical Ed25519 SPKI preserves fixed-width public material through native raw import', async t => {
  const data = JSON.parse(await readFile(new URL('../reference/browser/fixed-width-ed25519.json', import.meta.url)));
  const native = globalThis.crypto.subtle;
  const original = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  const calls = [];
  Object.defineProperty(globalThis, 'crypto', { configurable: true, value: { subtle: {
    importKey(format, bytes, ...args) {
      calls.push({ format, bytes: new Uint8Array(bytes) });
      if (format === 'spki') throw new DOMException('native SPKI rejected', 'DataError');
      return native.importKey(format, bytes, ...args);
    },
    exportKey: native.exportKey.bind(native), verify: native.verify.bind(native)
  } } });
  t.after(() => Object.defineProperty(globalThis, 'crypto', original));
  const bridge = createWebCryptoBridge({ allowedSuites: ['ed25519'] });
  const message = Buffer.from(data.message, 'hex');
  for (const row of data.vectors) {
    const spki = Buffer.from(row.spki, 'hex');
    const signature = Buffer.from(row.signature, 'hex');
    const key = await bridge.importPublicKey('ed25519', spki);
    assert.equal(await bridge.verify('ed25519', key, message, signature), true);
    const changed = Buffer.from(message);
    changed[0] ^= 1;
    assert.equal(await bridge.verify('ed25519', key, changed, signature), false);
    assert.deepEqual(await bridge.exportPublicKey('ed25519', key), new Uint8Array(spki));
    assert.deepEqual(calls.at(-1), { format: 'raw', bytes: new Uint8Array(spki.subarray(12)) });
  }
  const spki = Buffer.from(data.vectors[0].spki, 'hex');
  const malformed = [spki.subarray(12), spki.subarray(0, -1), Buffer.concat([spki, Buffer.from([0])])];
  for (let index = 0; index < 12; index++) {
    const changed = Buffer.from(spki);
    changed[index] ^= 1;
    malformed.push(changed);
  }
  const withNull = Buffer.concat([Buffer.from('302c300706032b65700500032100', 'hex'), spki.subarray(12)]);
  malformed.push(withNull);
  for (const invalid of malformed) await assert.rejects(bridge.importPublicKey('ed25519', invalid), /canonical Ed25519 SPKI/);
  assert.equal(calls.length, data.vectors.length);
});

test('Ed25519 import rejects native failures and changed re-export without retry', async t => {
  const data = JSON.parse(await readFile(new URL('../reference/browser/fixed-width-ed25519.json', import.meta.url)));
  const spki = Buffer.from(data.vectors[0].spki, 'hex');
  const native = globalThis.crypto.subtle;
  const original = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  const calls = [];
  let fail = true;
  Object.defineProperty(globalThis, 'crypto', { configurable: true, value: { subtle: {
    importKey(format, ...args) {
      calls.push(format);
      if (fail) throw new DOMException('native raw rejected', 'DataError');
      return native.importKey(format, ...args);
    },
    async exportKey(format, key) {
      const encoded = new Uint8Array(await native.exportKey(format, key));
      encoded[encoded.length - 1] ^= 1;
      return encoded;
    }
  } } });
  t.after(() => Object.defineProperty(globalThis, 'crypto', original));
  const bridge = createWebCryptoBridge({ allowedSuites: ['ed25519'] });
  await assert.rejects(bridge.importPublicKey('ed25519', spki), { name: 'DataError' });
  fail = false;
  await assert.rejects(bridge.importPublicKey('ed25519', spki), /canonical SPKI/);
  assert.deepEqual(calls, ['raw', 'raw']);
});
