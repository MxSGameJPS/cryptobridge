const suites = new Map([
  ['ed25519', { name: 'Ed25519', size: 64 }],
  ['ecdsa-p256-sha256', { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256', size: 64 }]
]);

function keyAlgorithm(suite) {
  return suite.namedCurve ? { name: suite.name, namedCurve: suite.namedCurve } : { name: suite.name };
}

function signatureAlgorithm(suite) {
  return suite.hash ? { name: suite.name, hash: suite.hash } : { name: suite.name };
}

function requireKey(key, suite, type, usage) {
  if (!key || key.type !== type || key.algorithm?.name !== suite.name ||
      (suite.namedCurve && key.algorithm.namedCurve !== suite.namedCurve) ||
      !key.usages?.includes(usage)) throw new TypeError('Key does not match the selected suite and purpose');
}

function bytes(value) {
  if (!(value instanceof Uint8Array)) throw new TypeError('Expected byte data');
  return new Uint8Array(value);
}

function requireNoOptions(options) {
  if (options !== undefined) throw new TypeError('Signature options are not supported by this bridge');
}

export function createWebCryptoBridge({ allowedSuites } = {}) {
  if (!Array.isArray(allowedSuites) || allowedSuites.length < 1 || allowedSuites.length > suites.size ||
      !Array.from(allowedSuites).every(id => suites.has(id)) || new Set(allowedSuites).size !== allowedSuites.length) {
    throw new Error('An explicit supported suite allowlist is required');
  }
  const permitted = new Set(allowedSuites);
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('Web Crypto is unavailable');

  function authorize(id) {
    if (!permitted.has(id)) throw new Error('Suite not authorized for this operation');
    return suites.get(id);
  }

  return Object.freeze({
    provider: 'web-crypto',
    async generate(id) {
      const suite = authorize(id);
      const pair = await subtle.generateKey(keyAlgorithm(suite), false, ['sign', 'verify']);
      requireKey(pair.privateKey, suite, 'private', 'sign');
      requireKey(pair.publicKey, suite, 'public', 'verify');
      if (pair.privateKey.extractable !== false) throw new Error('Expected a non-extractable private key');
      return pair;
    },
    async sign(id, privateKey, message, options) {
      const suite = authorize(id);
      requireNoOptions(options);
      requireKey(privateKey, suite, 'private', 'sign');
      const signature = new Uint8Array(await subtle.sign(signatureAlgorithm(suite), privateKey, bytes(message)));
      if (signature.byteLength !== suite.size) throw new Error('Unexpected signature size');
      return signature;
    },
    async verify(id, publicKey, message, signature, options) {
      const suite = authorize(id);
      requireNoOptions(options);
      requireKey(publicKey, suite, 'public', 'verify');
      const data = bytes(message);
      const sig = bytes(signature);
      if (sig.byteLength !== suite.size) return false;
      return subtle.verify(signatureAlgorithm(suite), publicKey, sig, data);
    }
  });
}
