import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { readFile } from 'node:fs/promises';

test('fixed-width browser Ed25519 vectors reproduce with native Node crypto', async () => {
  const data = JSON.parse(await readFile(new URL('../reference/browser/fixed-width-ed25519.json', import.meta.url)));
  const message = Buffer.from(data.message, 'hex');
  assert.deepEqual(data.vectors.map(row => row.id), [
    'control', 'signature-s-leading-zero', 'public-leading-zero', 'signature-r-leading-zero'
  ]);
  for (const row of data.vectors) {
    const seed = createHash('sha256').update('cryptobridge-browser-fixture-v1:' + row.index).digest();
    const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
      format: 'der', type: 'pkcs8' });
    const publicKey = createPublicKey(privateKey);
    const spki = Buffer.from(row.spki, 'hex');
    const signature = Buffer.from(row.signature, 'hex');
    assert.equal(spki.length, 44);
    assert.equal(signature.length, 64);
    assert.deepEqual(publicKey.export({ format: 'der', type: 'spki' }), spki);
    const jwk = publicKey.export({ format: 'jwk' });
    assert.deepEqual(Object.keys(jwk).sort(), ['crv', 'kty', 'x']);
    assert.equal(jwk.crv, 'Ed25519');
    assert.equal(jwk.kty, 'OKP');
    const raw = Buffer.from(jwk.x, 'base64url');
    assert.equal(raw.length, 32);
    assert.deepEqual(raw, spki.subarray(12));
    const imported = createPublicKey({ key: jwk, format: 'jwk' });
    assert.deepEqual(imported.export({ format: 'der', type: 'spki' }), spki);
    assert.equal(verify(null, message, imported, signature), true);
    assert.deepEqual(sign(null, message, privateKey), signature);
    assert.equal(verify(null, message, publicKey, signature), true);
    const changed = Buffer.from(message);
    changed[0] ^= 1;
    assert.equal(verify(null, changed, publicKey, signature), false);
    const zeros = [spki[12], signature[0], signature[32]].map(value => value === 0);
    assert.deepEqual(zeros, [row.id === 'public-leading-zero', row.id === 'signature-r-leading-zero',
      row.id === 'signature-s-leading-zero']);
  }
});
