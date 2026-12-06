import test from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, webcrypto } from 'node:crypto';
import { createBridge } from '../packages/bridge/index.js';

// EN: RFC 8032 §7.1 public test keys; never use them outside tests.
// ES: Claves de prueba publicadas en el RFC 8032 §7.1; no usarlas fuera de las pruebas.
// PT: Chaves de teste publicadas no RFC 8032 §7.1; não usá-las fora dos testes.
const vectors = [
  {
    seed: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
    publicKey: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
    message: '',
    signature: 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'
  },
  {
    seed: '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
    publicKey: '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
    message: '72',
    signature: '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'
  }
];

function fixtureKeys(vector) {
  assert.match(vector.seed, /^[0-9a-f]{64}$/);
  assert.match(vector.publicKey, /^[0-9a-f]{64}$/);
  assert.match(vector.signature, /^[0-9a-f]{128}$/);
  const privateKey = createPrivateKey({
    key: Buffer.from('302e020100300506032b657004220420' + vector.seed, 'hex'),
    type: 'pkcs8', format: 'der'
  });
  const publicKey = createPublicKey({
    key: Buffer.from('302a300506032b6570032100' + vector.publicKey, 'hex'),
    type: 'spki', format: 'der'
  });
  return { privateKey, publicKey };
}

for (const [index, vector] of vectors.entries()) {
  test('RFC 8032 Ed25519 test ' + (index + 1), () => {
    const bridge = createBridge({ allowedSuites: ['ed25519'] });
    const { privateKey, publicKey } = fixtureKeys(vector);
    const message = Buffer.from(vector.message, 'hex');
    const expected = Buffer.from(vector.signature, 'hex');
    assert.deepEqual(createPublicKey(privateKey).export({ type: 'spki', format: 'der' }),
      publicKey.export({ type: 'spki', format: 'der' }));
    assert.deepEqual(bridge.sign('ed25519', privateKey, message), expected);
    assert.equal(bridge.verify('ed25519', publicKey, message, expected), true);
    const altered = Buffer.from(expected);
    altered[0] ^= 1;
    assert.equal(bridge.verify('ed25519', publicKey, message, altered), false);
  });
}

test('Ed25519 signatures interoperate with the Web Crypto API', async () => {
  const bridge = createBridge({ allowedSuites: ['ed25519'] });
  const pair = bridge.generate('ed25519');
  const message = Buffer.from('interoperability fixture');
  const algorithm = { name: 'Ed25519' };
  const publicKey = await webcrypto.subtle.importKey('spki', pair.publicKey.export({ type: 'spki', format: 'der' }), algorithm, false, ['verify']);
  const privateKey = await webcrypto.subtle.importKey('pkcs8', pair.privateKey.export({ type: 'pkcs8', format: 'der' }), algorithm, false, ['sign']);
  assert.equal(await webcrypto.subtle.verify(algorithm, publicKey, bridge.sign('ed25519', pair.privateKey, message), message), true);
  const signature = Buffer.from(await webcrypto.subtle.sign(algorithm, privateKey, message));
  assert.equal(bridge.verify('ed25519', pair.publicKey, message, signature), true);
});
