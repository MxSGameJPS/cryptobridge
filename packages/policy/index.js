export const policy = Object.freeze({
  version: '0.5.0',
  statuses: Object.freeze({
    'P-256': 'review',
    RSA: 'review',
    Ed25519: 'review',
    X25519: 'review',
    'ML-KEM': 'verify-context',
    'ML-DSA': 'verify-context',
    'SLH-DSA': 'verify-context',
    'SHA-1': 'review',
    MD5: 'review',
    'SHA-256': 'verify-context',
    'SHA-384': 'verify-context',
    'SHA-512': 'verify-context',
    'AES-GCM': 'verify-context',
    'AES-CBC': 'review',
    HMAC: 'verify-context',
    none: 'blocked',
    'P-384': 'review', 'P-521': 'review', DSA: 'review', DH: 'review',
    DES: 'review', '3DES': 'review', RC4: 'review', Blowfish: 'review',
    'AES-ECB': 'review', 'AES-CTR': 'verify-context', 'AES-CCM': 'verify-context',
    'AES-CFB': 'review', 'AES-OFB': 'review', 'AES-KW': 'verify-context',
    ChaCha20: 'review', 'ChaCha20-Poly1305': 'verify-context',
    PBKDF2: 'verify-context', HKDF: 'verify-context', scrypt: 'verify-context',
    'SHA-224': 'verify-context', 'SHA3-256': 'verify-context', 'SHA3-512': 'verify-context'
  })
});

export function evaluate(findings, activePolicy = policy) {
  return findings.map(finding => ({
    ...finding,
    status: Object.hasOwn(activePolicy.statuses, finding.algorithm)
      ? activePolicy.statuses[finding.algorithm] : 'unknown',
    ...(finding.algorithm === null && Array.isArray(finding.possibleAlgorithms) ? {
      possibleAlgorithmStatuses: finding.possibleAlgorithms.map(algorithm => ({
        algorithm,
        status: Object.hasOwn(activePolicy.statuses, algorithm)
          ? activePolicy.statuses[algorithm] : 'unknown'
      }))
    } : {})
  }));
}
