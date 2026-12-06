import { nodeProvider } from '../providers/node.js';

export function createBridge({ allowedSuites, provider = nodeProvider } = {}) {
  if (!Array.isArray(allowedSuites) || allowedSuites.length === 0) throw new Error('An explicit suite allowlist is required');
  const available = new Map(provider.suites.map(item => [item.id, item.purpose]));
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
    provider: provider.id,
    generate(id) {
      authorize(id);
      return provider.generate(id);
    },
    sign(id, privateKey, message, context) {
      authorize(id, 'signature');
      return provider.sign(id, privateKey, message, context);
    },
    verify(id, publicKey, message, signature, context) {
      authorize(id, 'signature');
      return provider.verify(id, publicKey, message, signature, context);
    },
    encapsulate(id, publicKey) {
      authorize(id, 'kem');
      return provider.encapsulate(id, publicKey);
    },
    decapsulate(id, privateKey, ciphertext) {
      authorize(id, 'kem');
      return provider.decapsulate(id, privateKey, ciphertext);
    }
  });
}
