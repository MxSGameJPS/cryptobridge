import { nodeProvider } from '../providers/node.js';

const methods = ['generate', 'sign', 'verify', 'encapsulate', 'decapsulate'];

function identifier(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 128 &&
    /^[a-zA-Z0-9][a-zA-Z0-9._:-]*$/.test(value);
}

function providerContract(provider) {
  if (!provider || typeof provider !== 'object' || !identifier(provider.id) ||
      !Array.isArray(provider.suites) || !provider.suites.length || provider.suites.length > 128) {
    throw new TypeError('Invalid provider contract');
  }
  const id = provider.id;
  const available = new Map();
  for (const suite of provider.suites) {
    if (!suite || !identifier(suite.id) || !['signature', 'kem'].includes(suite.purpose) ||
        available.has(suite.id)) throw new TypeError('Invalid or duplicate provider suite');
    available.set(suite.id, suite.purpose);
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
  if (!Array.isArray(allowedSuites) || allowedSuites.length === 0 || allowedSuites.length > 128 ||
      !allowedSuites.every(identifier)) throw new Error('An explicit suite allowlist is required');
  const { id: providerId, available, calls } = providerContract(provider);
  const permitted = new Set(allowedSuites);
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
    sign(id, privateKey, message, context) {
      authorize(id, 'signature');
      return outputBytes(calls.sign(id, privateKey, bytes(message), context));
    },
    verify(id, publicKey, message, signature, context) {
      authorize(id, 'signature');
      const verified = calls.verify(id, publicKey, bytes(message), bytes(signature), context);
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
