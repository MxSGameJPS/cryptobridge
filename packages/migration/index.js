const guidance = new Map([
  ['none', 'Investigate unsigned JOSE token configuration and trust boundaries before any reviewed migration.'],
  ['P-256', 'Identify signing or key agreement usage before considering protocol-specific alternatives.'],
  ['RSA', 'Identify signing, encryption or key transport usage and evaluate protocol-specific alternatives.'],
  ['Ed25519', 'Review signature interoperability and post-quantum requirements.'],
  ['X25519', 'Identify the key agreement protocol and investigate compatible migration options.'],
  ['ML-KEM', 'Verify parameter set, protocol integration and implementation provenance.'],
  ['ML-DSA', 'Verify parameter set, signature format and implementation provenance.'],
  ['SLH-DSA', 'Verify parameter set, signature size and implementation provenance.'],
  ['SHA-1', 'Determine whether the hash is used for security, legacy compatibility or non-security indexing.'],
  ['MD5', 'Determine whether the hash is used for security or non-security checksums.']
]);

export function plan(findings) {
  return [...new Set(findings.map(finding => finding.algorithm))].sort().map(algorithm => ({
    algorithm,
    action: guidance.get(algorithm) ?? 'Manual investigation required.',
    approvalRequired: true,
    steps: [
      'Confirm actual usage and data lifetime',
      'Inventory keys, consumers and protocol constraints',
      'Select standardized compatible implementation',
      'Test interoperability and rollback in isolation',
      'Obtain independent review before deployment'
    ]
  }));
}
