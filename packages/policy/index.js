export const policy = Object.freeze({
  version: '0.3.0',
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
    'SHA-512': 'verify-context'
  })
});

export function evaluate(findings) {
  return findings.map(finding => ({
    ...finding,
    status: Object.hasOwn(policy.statuses, finding.algorithm)
      ? policy.statuses[finding.algorithm] : 'unknown'
  }));
}
