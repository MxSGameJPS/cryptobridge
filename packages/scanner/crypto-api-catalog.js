const operation = 'operation';
const auxiliary = 'auxiliary';
const warning = 'warning';
const notCryptographic = 'not-cryptographic';

function classified(groups) {
  const entries = Object.create(null);
  for (const [classification, reason, methods] of groups) {
    for (const method of methods.split(' ')) {
      if (Object.hasOwn(entries, method)) throw new Error('Duplicate crypto API classification');
      entries[method] = Object.freeze({ classification, reason });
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
      'createHash hash createHmac createECDH generateKeyPair generateKeyPairSync createSign createVerify sign verify createCipheriv createDecipheriv createCipher createDecipher pbkdf2 pbkdf2Sync hkdf hkdfSync scrypt scryptSync publicEncrypt privateDecrypt privateEncrypt publicDecrypt createDiffieHellman createDiffieHellmanGroup getDiffieHellman diffieHellman encapsulate decapsulate createPrivateKey createPublicKey createSecretKey'],
    [operation, 'Key or derivation operation pending semantic support',
      'generateKey generateKeySync argon2 argon2Sync KeyObject.from ECDH.convertKey parsePKCS12 createMac'],
    [auxiliary, 'Random values or identifiers',
      'randomBytes randomFill randomFillSync randomInt randomUUID randomUUIDv7 getRandomValues'],
    [auxiliary, 'Comparison or prime utilities',
      'timingSafeEqual generatePrime generatePrimeSync checkPrime checkPrimeSync'],
    [auxiliary, 'Certificate handling or inspection',
      'X509Certificate Certificate Certificate.exportChallenge Certificate.exportPublicKey Certificate.verifySpkac'],
    [warning, 'Native constructor without a complete static operation contract',
      'Hash Hmac Cipher Decipher Cipheriv Decipheriv Sign Verify DiffieHellman DiffieHellmanGroup ECDH KeyObject'],
    [warning, 'Provider or compliance configuration requires review', 'setFips setEngine'],
    [notCryptographic, 'Capability or memory query, not a cryptographic operation',
      'getCipherInfo getCiphers getCurves getHashes getMacs getFips secureHeapUsed']
  ]),
  webcrypto: classified([
    [operation, 'Existing static operation contract',
      'encrypt decrypt sign verify digest generateKey deriveKey deriveBits importKey wrapKey unwrapKey'],
    [operation, 'Key handling or encapsulation pending semantic support',
      'exportKey getPublicKey encapsulateBits encapsulateKey decapsulateBits decapsulateKey']
  ]),
  'webcrypto-root': classified([
    [auxiliary, 'Random values or identifiers', 'getRandomValues randomUUID']
  ]),
  tls: classified([
    [auxiliary, 'Explicit TLS connection or configuration', 'connect createServer createSecureContext']
  ]),
  https: classified([
    [auxiliary, 'Explicit TLS server or agent configuration', 'createServer Agent']
  ]),
  http2: classified([
    [auxiliary, 'Explicit TLS server configuration', 'createSecureServer']
  ]),
  jsonwebtoken: classified([
    [auxiliary, 'Decoding without verification', 'decode']
  ]),
  jws: classified([
    [auxiliary, 'Decoding without verification', 'decode']
  ]),
  jose: classified([
    [auxiliary, 'Decoding without verification', 'decodeJwt decodeProtectedHeader']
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
