import { nodeProvider } from '../providers/node.js';

const methods = ['generate', 'sign', 'verify', 'encapsulate', 'decapsulate'];

function identifier(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 128 &&
    /^[a-zA-Z0-9][a-zA-Z0-9._:-]*$/.test(value);
}

function snapshotAllowlist(allowedSuites) {
  if (!Array.isArray(allowedSuites)) throw new Error('An explicit suite allowlist is required');
  const length = allowedSuites.length;
  if (length === 0 || length > 128) throw new Error('An explicit suite allowlist is required');
  const permitted = new Set();
  for (let i = 0; i < length; i++) {
    const id = Object.hasOwn(allowedSuites, i) ? allowedSuites[i] : undefined;
    if (!identifier(id)) throw new Error('An explicit suite allowlist is required');
    permitted.add(id);
  }
  return permitted;
}

function providerContract(provider) {
  if (!provider || typeof provider !== 'object') throw new TypeError('Invalid provider contract');
  const { id, suites } = provider;
  if (!identifier(id) || !Array.isArray(suites)) throw new TypeError('Invalid provider contract');
  const length = suites.length;
  if (!length || length > 128) throw new TypeError('Invalid provider contract');
  const available = new Map();
  for (let i = 0; i < length; i++) {
    const suite = Object.hasOwn(suites, i) ? suites[i] : undefined;
    if (!suite) throw new TypeError('Invalid or duplicate provider suite');
    const { id: suiteId, purpose } = suite;
    if (!identifier(suiteId) || !['signature', 'kem'].includes(purpose) ||
        available.has(suiteId)) throw new TypeError('Invalid or duplicate provider suite');
    available.set(suiteId, purpose);
  }
  const calls = {};
  for (const name of methods) {
    const method = provider[name];
    if (typeof method !== 'function') throw new TypeError('Missing provider method: ' + name);
    calls[name] = method.bind(provider);
  }
  return { id, available, calls: Object.freeze(calls) };
}

function bytes(value) {
  if (!(value instanceof Uint8Array)) throw new TypeError('Expected byte data');
  return value;
}

function outputBytes(value) {
  if (!(value instanceof Uint8Array) || value.byteLength === 0) {
    throw new TypeError('Invalid provider byte output');
  }
  return value;
}

export function createBridge({ allowedSuites, provider = nodeProvider } = {}) {
  const permitted = snapshotAllowlist(allowedSuites);
  const { id: providerId, available, calls } = providerContract(provider);
  for (const id of permitted) {
    if (!available.has(id)) throw new Error('Unknown suite in allowlist');
  }

  function authorize(id, purpose) {
    if (!permitted.has(id) || (purpose && available.get(id) !== purpose)) {
      throw new Error('Suite not authorized for this operation');
    }
  }

  return Object.freeze({
    provider: providerId,
    generate(id) {
      authorize(id);
      const pair = calls.generate(id);
      if (!pair || pair.privateKey == null || pair.publicKey == null) {
        throw new TypeError('Invalid provider key pair');
      }
      return pair;
    },
    sign(id, privateKey, message, signatureArgument) {
      authorize(id, 'signature');
      return outputBytes(calls.sign(id, privateKey, bytes(message), signatureArgument));
    },
    verify(id, publicKey, message, signature, signatureArgument) {
      authorize(id, 'signature');
      const verified = calls.verify(id, publicKey, bytes(message), bytes(signature), signatureArgument);
      if (typeof verified !== 'boolean') throw new TypeError('Invalid provider verification result');
      return verified;
    },
    encapsulate(id, publicKey) {
      authorize(id, 'kem');
      const result = calls.encapsulate(id, publicKey);
      if (!result) throw new TypeError('Invalid provider encapsulation');
      outputBytes(result.sharedKey);
      outputBytes(result.ciphertext);
      return result;
    },
    decapsulate(id, privateKey, ciphertext) {
      authorize(id, 'kem');
      return outputBytes(calls.decapsulate(id, privateKey, bytes(ciphertext)));
    }
  });
}
