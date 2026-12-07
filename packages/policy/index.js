export const policy = Object.freeze({
  version: '0.4.0',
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
    HMAC: 'verify-context'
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
