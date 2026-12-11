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

const p256Order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const p256HalfOrder = p256Order >> 1n;

function ecdsaOptions(options) {
  if (options === undefined) return { dsaEncoding: 'der', lowS: false };
  if (!options || Object.getPrototypeOf(options) !== Object.prototype ||
      Object.getOwnPropertySymbols(options).length !== 0 ||
      Object.getOwnPropertyNames(options).some(key => !['dsaEncoding', 'lowS'].includes(key))) {
    throw new TypeError('Expected explicit ECDSA encoding options');
  }
  const encoding = Object.getOwnPropertyDescriptor(options, 'dsaEncoding');
  const canonical = Object.getOwnPropertyDescriptor(options, 'lowS');
  const dsaEncoding = encoding?.value;
  const lowS = canonical?.value;
  if (!encoding || !Object.hasOwn(encoding, 'value') ||
      !['der', 'ieee-p1363'].includes(dsaEncoding) ||
      (canonical && (!Object.hasOwn(canonical, 'value') ||
        (lowS !== undefined && typeof lowS !== 'boolean')))) {
    throw new TypeError('Expected explicit ECDSA encoding options');
  }
  if (lowS && dsaEncoding !== 'ieee-p1363') {
    throw new Error('Low-S mode requires IEEE-P1363 encoding');
  }
  return { dsaEncoding, lowS: lowS === true };
}

function signatureScalar(signature) {
  if (signature.byteLength !== 64) return;
  return BigInt('0x' + Buffer.from(signature.subarray(32)).toString('hex'));
}

function normalizeLowS(signature) {
  const s = signatureScalar(signature);
  if (s === undefined || s <= 0n || s >= p256Order) throw new Error('Invalid native P-256 signature');
  if (s > p256HalfOrder) {
    Buffer.from((p256Order - s).toString(16).padStart(64, '0'), 'hex').copy(signature, 32);
  }
  return signature;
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
  sign(id, privateKey, message, signatureArgument) {
    const suite = getSuite(id, 'signature');
    requireKey(privateKey, suite, 'private');
    requireBytes(message);
    if (suite.type === 'ec') {
      const { dsaEncoding, lowS } = ecdsaOptions(signatureArgument);
      const signature = crypto.sign(suite.digest, message, { key: privateKey, dsaEncoding });
      return lowS ? normalizeLowS(signature) : signature;
    }
    return crypto.sign(suite.digest, message, signatureKey(suite, privateKey, signatureArgument));
  },
  verify(id, publicKey, message, signature, signatureArgument) {
    const suite = getSuite(id, 'signature');
    requireKey(publicKey, suite, 'public');
    requireBytes(message);
    requireBytes(signature);
    if (suite.type === 'ec') {
      const { dsaEncoding, lowS } = ecdsaOptions(signatureArgument);
      if (dsaEncoding === 'ieee-p1363' && signature.byteLength !== 64) return false;
      if (lowS) {
        const s = signatureScalar(signature);
        if (s <= 0n || s > p256HalfOrder) return false;
      }
      return crypto.verify(suite.digest, message, { key: publicKey, dsaEncoding }, signature);
    }
    return crypto.verify(suite.digest, message, signatureKey(suite, publicKey, signatureArgument), signature);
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
