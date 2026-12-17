import * as crypto from 'node:crypto';
import { nodeProvider } from './node.js';

function probe(operations, name, run) {
  try {
    const result = run();
    operations[name] = 'available';
    return result;
  } catch (error) {
    operations[name] = ['ERR_INVALID_ARG_VALUE', 'ERR_OSSL_EVP_UNSUPPORTED', 'ERR_CRYPTO_UNSUPPORTED_OPERATION'].includes(error?.code)
      ? 'unavailable' : 'unknown';
  }
}

function suiteCapability(suite, runProbes) {
  const operations = suite.purpose === 'signature'
    ? { generate: 'unknown', sign: 'unknown', verify: 'unknown' }
    : { generate: 'unknown', encapsulate: typeof crypto.encapsulate === 'function' ? 'unknown' : 'unavailable',
      decapsulate: typeof crypto.decapsulate === 'function' ? 'unknown' : 'unavailable' };
  if (runProbes) {
    const keys = probe(operations, 'generate', () => nodeProvider.generate(suite.id));
    if (keys) {
      if (suite.purpose === 'signature') {
        const message = Buffer.from('CryptoBridge capability probe');
        const signature = probe(operations, 'sign', () => nodeProvider.sign(suite.id, keys.privateKey, message));
        if (signature) probe(operations, 'verify', () => {
          if (!nodeProvider.verify(suite.id, keys.publicKey, message, signature)) throw new Error('Probe verification failed');
          return true;
        });
      } else if (operations.encapsulate !== 'unavailable') {
        const encrypted = probe(operations, 'encapsulate', () => nodeProvider.encapsulate(suite.id, keys.publicKey));
        if (encrypted && operations.decapsulate !== 'unavailable') {
          let recovered;
          try {
            probe(operations, 'decapsulate', () => {
              recovered = nodeProvider.decapsulate(suite.id, keys.privateKey, encrypted.ciphertext);
              if (recovered.length !== encrypted.sharedKey.length || !crypto.timingSafeEqual(recovered, encrypted.sharedKey)) {
                throw new Error('Probe shared secret mismatch');
              }
              return true;
            });
          } finally {
            recovered?.fill(0);
            encrypted.sharedKey.fill(0);
          }
        } else encrypted?.sharedKey.fill(0);
      }
    }
  }
  const values = Object.values(operations);
  const status = values.includes('unavailable') ? 'unavailable' :
    values.every(value => value === 'available') ? 'available' : 'unknown';
  return { id: suite.id, purpose: suite.purpose, status, operations };
}

export function capabilities(options = {}) {
  if (!options || Object.getPrototypeOf(options) !== Object.prototype ||
      Object.keys(options).some(key => key !== 'probeSuites') ||
      (options.probeSuites !== undefined && typeof options.probeSuites !== 'boolean')) {
    throw new TypeError('Expected capability probe options');
  }
  return {
    runtime: process.version, openssl: process.versions.openssl,
    curves: crypto.getCurves().sort(), hashes: crypto.getHashes().sort(), ciphers: crypto.getCiphers().sort(),
    suites: nodeProvider.suites.map(suite => suiteCapability(suite, options.probeSuites === true)),
    note: 'Runtime enumeration and optional local round trips only; do not establish security, certification or protocol support.'
  };
}
