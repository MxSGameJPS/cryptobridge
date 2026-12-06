import * as crypto from 'node:crypto';

const suites = new Map([
  ['ed25519', { purpose: 'signature', type: 'ed25519', digest: null }],
  ['ecdsa-p256-sha256', { purpose: 'signature', type: 'ec', curve: 'prime256v1', digest: 'sha256' }],
  ['ml-dsa-65', { purpose: 'signature', type: 'ml-dsa-65', digest: null }],
  ['ml-kem-768', { purpose: 'kem', type: 'ml-kem-768' }]
]);

function getSuite(id, purpose) {
  const suite = suites.get(id);
  if (!suite || (purpose && suite.purpose !== purpose)) throw new Error('Unsupported suite for this operation');
  return suite;
}

function requireKey(key, suite, type) {
  if (!(key instanceof crypto.KeyObject) || key.type !== type || key.asymmetricKeyType !== suite.type ||
      (suite.curve && key.asymmetricKeyDetails?.namedCurve !== suite.curve)) {
    throw new Error('Key does not match the selected suite and purpose');
  }
}

function requireBytes(value) {
  if (!Buffer.isBuffer(value) && !(value instanceof Uint8Array)) throw new TypeError('Expected byte data');
}

function signatureKey(suite, key, context) {
  if (context === undefined) return key;
  if (suite.type !== 'ml-dsa-65') throw new Error('Context is not supported by this suite');
  requireBytes(context);
  if (context.byteLength > 255) throw new RangeError('Signature context exceeds 255 bytes');
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 24 || (major === 24 && minor < 8)) throw new Error('Signature context requires Node.js 24.8 or newer');
  return { key, context };
}

export const nodeProvider = Object.freeze({
  id: 'node-crypto',
  suites: Object.freeze([...suites].map(([id, suite]) => Object.freeze({ id, purpose: suite.purpose }))),
  generate(id) {
    const suite = getSuite(id);
    const options = suite.curve ? { namedCurve: suite.curve } : {};
    return crypto.generateKeyPairSync(suite.type, options);
  },
  sign(id, privateKey, message, context) {
    const suite = getSuite(id, 'signature');
    requireKey(privateKey, suite, 'private');
    requireBytes(message);
    return crypto.sign(suite.digest, message, signatureKey(suite, privateKey, context));
  },
  verify(id, publicKey, message, signature, context) {
    const suite = getSuite(id, 'signature');
    requireKey(publicKey, suite, 'public');
    requireBytes(message);
    requireBytes(signature);
    return crypto.verify(suite.digest, message, signatureKey(suite, publicKey, context), signature);
  },
  encapsulate(id, publicKey) {
    const suite = getSuite(id, 'kem');
    requireKey(publicKey, suite, 'public');
    if (typeof crypto.encapsulate !== 'function') throw new Error('KEM unavailable in this Node.js runtime');
    return crypto.encapsulate(publicKey);
  },
  decapsulate(id, privateKey, ciphertext) {
    const suite = getSuite(id, 'kem');
    requireKey(privateKey, suite, 'private');
    requireBytes(ciphertext);
    if (typeof crypto.decapsulate !== 'function') throw new Error('KEM unavailable in this Node.js runtime');
    return crypto.decapsulate(privateKey, ciphertext);
  }
});
