import { jweSuiteComponents } from './jwe-evidence.js';
import { joseFamily } from './jose-evidence.js';

const otp = ['hotp.gen', 'hotp.verify', 'totp.gen', 'totp.verify'];
const otpauth = ['HOTP.generate', 'HOTP.validate', 'TOTP.generate', 'TOTP.validate'];
const literalHashes = ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512', 'MD5'];

const nip59 = ['nip59.createSeal', 'nip59.createWrap', 'nip59.wrapEvent'];
const shared = [...nip59, 'nip59.unwrapEvent'];
const nostr = {
  'signature Schnorr': ['finalizeEvent', 'finishEvent', 'signEvent', 'getSignature', ...nip59],
  'verification Schnorr': ['verifyEvent', 'verifySignature', 'nip59.unwrapEvent'],
  'key-agreement ECDH': ['nip04.encrypt', 'nip04.decrypt', 'nip44.getConversationKey', ...shared],
  'key-derivation HKDF': ['nip44.getConversationKey', 'nip44.encrypt', 'nip44.decrypt', ...shared],
  'mac HMAC': ['nip44.encrypt', 'nip44.decrypt', ...shared]
};

// EN: Closed list, so no other library gains claims.
// ES: Lista cerrada: otras bibliotecas no ganan afirmaciones.
// PT: Lista fechada: outras bibliotecas não ganham afirmações.
function adapterEvidence(library, method, purpose, name, hash, curve) {
  if (library === 'notp' && name === 'HMAC' && purpose === 'mac' && otp.includes(method) && hash === 'SHA-1' ||
      library === 'otpauth' && name === 'HMAC' && purpose === 'mac' && otpauth.includes(method) &&
      ['SHA-1', 'SHA-256'].includes(hash) ||
      library === 'password-hash' && name === 'HMAC' && purpose === 'password-hashing' && method === 'generate' &&
      literalHashes.includes(hash)) return { configuredHash: hash };
  if (library === 'nostr-tools' && nostr[purpose + ' ' + name]?.includes(method)) {
    if (name === 'ECDH') return curve === 'secp256k1' ? { curve } : undefined;
    if (hash !== 'SHA-256') return;
    if (name !== 'Schnorr') return { configuredHash: hash };
    return curve === 'secp256k1' ? { curve, configuredHash: hash } : undefined;
  }
  if (library !== 'web-push') return;
  if (method === 'getVapidHeaders' && purpose === 'signature' && name === 'ECDSA' && curve === 'P-256' &&
      hash === 'SHA-256') return { curve, configuredHash: hash };
  if (method !== 'encrypt') return;
  if (purpose === 'key-agreement' && name === 'ECDH' && curve === 'P-256') return { curve };
  if (purpose === 'key-derivation' && name === 'HKDF' && hash === 'SHA-256') return { configuredHash: hash };
}

export function staticParameterEvidence(operation) {
  if (operation?.confidence !== 'static-call') return;
  const name = operation.algorithm;
  const value = operation.parameters?.parameterSetIdentifier;
  const suite = operation.parameters?.jweSuite;
  const identifier = operation.parameters?.joseAlgorithm;
  const library = operation.library;
  const purpose = operation.purpose;
  const domain = purpose === 'key-management' ? 'key' :
    ['encryption', 'decryption'].includes(purpose) ? 'content' : undefined;
  const permitted = library === 'jose' && (domain || ['signature', 'verification', 'key-generation', 'key-import'].includes(purpose)) ||
    ['jsonwebtoken', 'jws'].includes(library) && ['signature', 'verification'].includes(purpose);
  const jose = permitted && typeof identifier === 'string' && joseFamily(identifier, domain) === name &&
    typeof name === 'string' ? { joseAlgorithm: identifier } : {};
  if (operation.library === 'jose' && typeof suite === 'string') {
    const component = jweSuiteComponents(suite, operation.purpose)?.find(item =>
      item.algorithm === name && item.parameters.parameterSetIdentifier === value);
    if (component) return { ...component.parameters };
  }
  if (typeof value === 'string' && (
    /^AES-(GCM|CBC|ECB|CTR|CCM|CFB|OFB|KW)$/.test(name) && ['128', '192', '256'].includes(value) ||
    name === 'AES' && ['128', '192', '256'].includes(value) ||
    name === 'ML-KEM' && ['512', '768', '1024'].includes(value) ||
    name === 'ML-DSA' && ['44', '65', '87'].includes(value)
  )) return { parameterSetIdentifier: value, ...jose };
  const bits = operation.parameters?.modulusLength;
  const divisor = operation.parameters?.divisorLength;
  const padding = operation.parameters?.rsaPadding;
  const native = ['crypto', 'node:crypto'].includes(library) && operation.algorithmRole !== 'allowlist';
  const validBits = value => Number.isSafeInteger(value) && value > 0 && value <= 65536;
  if (native && name === 'DSA' && purpose === 'key-generation' &&
      ['generateKeyPair', 'generateKeyPairSync'].includes(operation.method)) {
    const sizes = { ...(validBits(bits) ? { modulusLength: bits } : {}),
      ...(validBits(divisor) ? { divisorLength: divisor } : {}) };
    if (Object.keys(sizes).length) return sizes;
  }
  if (native && name === 'RSA' &&
      (operation.method === 'publicEncrypt' && purpose === 'encryption' ||
       operation.method === 'privateDecrypt' && purpose === 'decryption') &&
      ['RSA_PKCS1_PADDING', 'RSA_PKCS1_OAEP_PADDING', 'RSA_NO_PADDING'].includes(padding)) return { rsaPadding: padding };
  const curve = operation.parameters?.curve;
  const configuredHash = operation.parameters?.configuredHash;
  if (library === 'sshpk' && operation.algorithmRole !== 'allowlist' &&
      operation.libraryVersion?.status === 'verified' && operation.libraryVersion.version === '1.18.0') {
    if (name === 'ECDSA' && purpose === 'key-generation' && ['generatePrivateKey', 'PrivateKey.generate'].includes(operation.method) &&
        ['nistp256', 'nistp384', 'nistp521'].includes(curve)) return { curve };
    if ([null, 'ECDSA', 'Ed25519'].includes(name) && literalHashes.includes(configuredHash) &&
        (operation.method === 'createSign' && purpose === 'signature' ||
         operation.method === 'createVerify' && purpose === 'verification')) return { configuredHash };
  }
  if (library === 'cookie-signature' && name === 'HMAC' && purpose === 'mac' && operation.algorithmRole !== 'allowlist' &&
      ['sign', 'unsign'].includes(operation.method) && configuredHash === 'SHA-256') return { configuredHash };
  const adapted = operation.algorithmRole !== 'allowlist' &&
    adapterEvidence(library, operation.method, purpose, name, configuredHash, operation.parameters?.curve);
  if (adapted) return adapted;
  const keyHash = ['RSA', 'HMAC'].includes(name) &&
    (operation.method === 'generateKey' && purpose === 'key-generation' ||
      ['importKey', 'unwrapKey'].includes(operation.method) && purpose === 'key-import');
  const derivationHash = ['HKDF', 'PBKDF2'].includes(name) && purpose === 'key-derivation' &&
    ['deriveBits', 'deriveKey'].includes(operation.method);
  const ecSignatureHash = ['P-256', 'P-384', 'P-521'].includes(name) &&
    (operation.method === 'sign' && purpose === 'signature' ||
      operation.method === 'verify' && purpose === 'verification');
  const rsaScheme = operation.parameters?.rsaScheme;
  const configured = library === 'webcrypto' && operation.algorithmRole !== 'allowlist' &&
    (keyHash || derivationHash || ecSignatureHash) && ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'].includes(configuredHash)
    ? { configuredHash, ...(name === 'RSA' && keyHash &&
        ['RSA-PSS', 'RSA-OAEP', 'RSASSA-PKCS1-v1_5'].includes(rsaScheme) ? { rsaScheme } : {}) } : {};
  if (name === 'RSA' && operation.purpose === 'key-generation' &&
      Number.isSafeInteger(bits) && bits > 0 && bits <= 65536) return { modulusLength: bits, ...configured };
  if (configured.configuredHash) return configured;
  if (jose.joseAlgorithm) return jose;
}
