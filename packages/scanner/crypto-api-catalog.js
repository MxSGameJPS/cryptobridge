const operation = 'operation';
const auxiliary = 'auxiliary';
const warning = 'warning';
const notCryptographic = 'not-cryptographic';

function classified(groups) {
  const entries = Object.create(null);
  for (const [classification, reason, methods, category] of groups) {
    for (const method of methods.split(' ')) {
      if (Object.hasOwn(entries, method)) throw new Error('Duplicate crypto API classification');
      entries[method] = Object.freeze({ classification, reason, ...(category ? { category } : {}) });
    }
  }
  return Object.freeze(entries);
}

// EN: This is a source-coverage catalogue, not a claim that an algorithm or runtime behavior is known.
// ES: Es un catálogo de cobertura de código, no una afirmación de algoritmo o comportamiento en ejecución.
// PT: É um catálogo de cobertura de código, não uma afirmação de algoritmo ou comportamento em execução.
export const cryptoApis = Object.freeze({
  'node:crypto': classified([
    [operation, 'Existing static operation contract',
      'createHash hash createHmac createECDH generateKeyPair generateKeyPairSync createSign createVerify sign verify createCipheriv createDecipheriv createCipher createDecipher pbkdf2 pbkdf2Sync hkdf hkdfSync scrypt scryptSync publicEncrypt privateDecrypt privateEncrypt publicDecrypt createDiffieHellman createDiffieHellmanGroup getDiffieHellman diffieHellman encapsulate decapsulate createPrivateKey createPublicKey createSecretKey generateKey generateKeySync argon2 argon2Sync KeyObject.from'],
    [operation, 'Key or derivation operation pending semantic support',
      'ECDH.convertKey parsePKCS12 createMac'],
    [auxiliary, 'Random values or identifiers',
      'randomBytes randomFill randomFillSync randomInt getRandomValues', 'randomness'],
    [auxiliary, 'Random identifiers', 'randomUUID randomUUIDv7', 'identifier'],
    [auxiliary, 'Constant-time comparison', 'timingSafeEqual', 'constant-time-comparison'],
    [auxiliary, 'Prime utilities', 'generatePrime generatePrimeSync checkPrime checkPrimeSync', 'prime-utility'],
    [auxiliary, 'Certificate handling or inspection',
      'X509Certificate Certificate Certificate.exportChallenge Certificate.exportPublicKey Certificate.verifySpkac', 'certificate'],
    [warning, 'Native constructor without a complete static operation contract',
      'Hash Hmac Cipher Decipher Cipheriv Decipheriv Sign Verify DiffieHellman DiffieHellmanGroup ECDH KeyObject'],
    [warning, 'Provider or compliance configuration requires review', 'setFips setEngine'],
    [notCryptographic, 'Capability or memory query, not a cryptographic operation',
      'getCipherInfo getCiphers getCurves getHashes getMacs getFips secureHeapUsed']
  ]),
  webcrypto: classified([
    [operation, 'Existing static operation contract',
      'encrypt decrypt sign verify digest generateKey deriveKey deriveBits importKey wrapKey unwrapKey exportKey getPublicKey encapsulateBits encapsulateKey decapsulateBits decapsulateKey']
  ]),
  'webcrypto-root': classified([
    [auxiliary, 'Random values or identifiers', 'getRandomValues', 'randomness'],
    [auxiliary, 'Random identifiers', 'randomUUID', 'identifier']
  ]),
  tls: classified([
    [auxiliary, 'Explicit TLS connection or configuration', 'connect createServer createSecureContext', 'tls']
  ]),
  https: classified([
    [auxiliary, 'Explicit TLS server or agent configuration', 'createServer Agent', 'tls']
  ]),
  http2: classified([
    [auxiliary, 'Explicit TLS server configuration', 'createSecureServer', 'tls']
  ]),
  jsonwebtoken: classified([
    [auxiliary, 'Decoding without verification', 'decode', 'unverified-decoding']
  ]),
  jws: classified([
    [auxiliary, 'Decoding without verification', 'decode', 'unverified-decoding']
  ]),
  jose: classified([
    [auxiliary, 'Decoding without verification', 'decodeJwt decodeProtectedHeader', 'unverified-decoding']
  ])
});

export function coverageLibrary(library) {
  return library === 'crypto' ? 'node:crypto' : ['node:tls', 'node:https', 'node:http2'].includes(library)
    ? library.slice(5) : Object.hasOwn(cryptoApis, library) ? library : undefined;
}

export function apiClassification(library, method) {
  const name = coverageLibrary(library);
  return name === undefined ? undefined : cryptoApis[name][method];
}
