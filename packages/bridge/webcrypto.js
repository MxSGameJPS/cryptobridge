const suites = new Map([
  ['ed25519', { name: 'Ed25519', size: 64 }],
  ['ecdsa-p256-sha256', { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256', size: 64 }]
]);

const ed25519SpkiPrefix = Uint8Array.of(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00);

function ed25519PublicBytes(encoded) {
  if (encoded.length !== ed25519SpkiPrefix.length + 32 ||
      ed25519SpkiPrefix.some((value, index) => encoded[index] !== value)) {
    throw new TypeError('Expected canonical Ed25519 SPKI encoding');
  }
  return encoded.slice(ed25519SpkiPrefix.length);
}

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

function publicKeyBytes(value) {
  if (!(value instanceof Uint8Array)) throw new TypeError('Expected byte data');
  if (value.byteLength === 0 || value.byteLength > 1024) throw new TypeError('Invalid SPKI size');
  return bytes(value);
}

async function exportSpki(subtle, key, suite) {
  requireKey(key, suite, 'public', 'verify');
  if (key.extractable !== true) throw new TypeError('Public key is not extractable');
  return publicKeyBytes(new Uint8Array(await subtle.exportKey('spki', key)));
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
  return buildBridge(permitted, subtle);
}

function buildBridge(permitted, subtle, generationStage) {
  function authorize(id) {
    if (!permitted.has(id)) throw new Error('Suite not authorized for this operation');
    return suites.get(id);
  }

  return Object.freeze({
    provider: 'web-crypto',
    async generate(id) {
      const suite = authorize(id);
      generationStage?.('native');
      const pair = await subtle.generateKey(keyAlgorithm(suite), false, ['sign', 'verify']);
      generationStage?.('key-contract');
      requireKey(pair.privateKey, suite, 'private', 'sign');
      requireKey(pair.publicKey, suite, 'public', 'verify');
      if (pair.privateKey.extractable !== false) throw new Error('Expected a non-extractable private key');
      return pair;
    },
    async importPublicKey(id, spki) {
      const suite = authorize(id);
      const encoded = publicKeyBytes(spki);
      const format = id === 'ed25519' ? 'raw' : 'spki';
      const data = format === 'raw' ? ed25519PublicBytes(encoded) : encoded;
      const key = await subtle.importKey(format, data, keyAlgorithm(suite), true, ['verify']);
      if (key?.usages?.length !== 1 || key.usages[0] !== 'verify') {
        throw new TypeError('Expected a verify-only public key');
      }
      const canonical = await exportSpki(subtle, key, suite);
      if (encoded.length !== canonical.length || encoded.some((value, index) => value !== canonical[index])) {
        throw new TypeError('Expected canonical SPKI encoding');
      }
      return key;
    },
    async exportPublicKey(id, publicKey) {
      const suite = authorize(id);
      return exportSpki(subtle, publicKey, suite);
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
      const verified = await subtle.verify(signatureAlgorithm(suite), publicKey, sig, data);
      if (typeof verified !== 'boolean') throw new TypeError('Invalid Web Crypto verification result');
      return verified;
    }
  });
}

function initialStatus(subtle, method) {
  return typeof subtle?.[method] === 'function' ? 'unknown' : 'unavailable';
}

function failureStatus(error) {
  return error?.name === 'NotSupportedError' ? 'unavailable' : 'unknown';
}

const probeErrorNames = new Set([
  'Error', 'TypeError', 'NotSupportedError', 'OperationError', 'DataError',
  'InvalidAccessError', 'SyntaxError', 'InvalidStateError', 'AbortError', 'SecurityError'
]);

function probeFailure(operation, stage, error) {
  return { operation, stage, error: probeErrorNames.has(error?.name) ? error.name : 'OtherError' };
}

async function probeSignature(subtle, id, operations) {
  if (operations.generate === 'unavailable') return;
  let stage = 'native';
  const bridge = buildBridge(new Set([id]), subtle, value => { stage = value; });
  let pair;
  try {
    pair = await bridge.generate(id);
    operations.generate = 'available';
  } catch (error) {
    operations.generate = failureStatus(error);
    return probeFailure('generate', stage, error);
  }
  if (operations.sign === 'unavailable') return;
  const message = new Uint8Array([67, 66, 1]);
  let signature;
  try {
    signature = await bridge.sign(id, pair.privateKey, message);
    operations.sign = 'available';
  } catch (error) {
    operations.sign = failureStatus(error);
    return probeFailure('sign', 'operation', error);
  }
  if (operations.verify === 'unavailable') return;
  try {
    const changed = new Uint8Array([67, 66, 2]);
    if (await bridge.verify(id, pair.publicKey, message, signature) === true &&
        await bridge.verify(id, pair.publicKey, changed, signature) === false) {
      operations.verify = 'available';
    } else {
      return { operation: 'verify', stage: 'operation', error: 'VerificationMismatch' };
    }
  } catch (error) {
    operations.verify = failureStatus(error);
    return probeFailure('verify', 'operation', error);
  }
}

export async function webCryptoCapabilities({ probeSuites = false, includeProbeDiagnostics = false } = {}) {
  if (typeof probeSuites !== 'boolean' || typeof includeProbeDiagnostics !== 'boolean') {
    throw new TypeError('Expected boolean capability options');
  }
  const subtle = globalThis.crypto?.subtle;
  const secureContext = typeof globalThis.isSecureContext === 'boolean' ? globalThis.isSecureContext : null;
  const results = [];
  for (const id of suites.keys()) {
    const operations = {
      generate: initialStatus(subtle, 'generateKey'),
      sign: initialStatus(subtle, 'sign'),
      verify: initialStatus(subtle, 'verify')
    };
    const failure = probeSuites && subtle ? await probeSignature(subtle, id, operations) : undefined;
    results.push({ id, purpose: 'signature', operations,
      ...(includeProbeDiagnostics && failure ? { probeFailure: failure } : {}) });
  }
  return { provider: 'web-crypto', webCrypto: !!subtle, secureContext, probed: probeSuites, suites: results };
}
