const baseline = [
  'confirm-usage-and-data-lifetime',
  'inventory-consumers-and-protocol',
  'review-key-lifecycle',
  'select-standardized-compatible-provider',
  'test-positive-negative-interoperability',
  'define-isolated-rollback',
  'obtain-independent-review'
];

const purposeRequirements = new Map([
  ['signature', ['preserve-signature-format', 'validate-verifier-compatibility']],
  ['verification', ['preserve-existing-verification', 'review-accepted-algorithms']],
  ['signature-digest', ['resolve-signing-scheme', 'preserve-signature-format']],
  ['verification-digest', ['resolve-signing-scheme', 'preserve-existing-verification']],
  ['encryption', ['review-nonce-and-authentication', 'validate-ciphertext-compatibility']],
  ['decryption', ['preserve-existing-ciphertext', 'review-authentication-failures']],
  ['key-agreement', ['review-authenticated-key-establishment']],
  ['encapsulation', ['review-authenticated-key-establishment', 'validate-ciphertext-compatibility']],
  ['decapsulation', ['review-authenticated-key-establishment', 'review-implicit-rejection']],
  ['key-derivation', ['review-kdf-context-and-inputs']],
  ['password-hashing', ['review-password-work-factor', 'preserve-stored-hash-verification']],
  ['password-verification', ['preserve-stored-hash-verification']],
  ['salt-generation', ['review-random-source-and-work-factor']],
  ['key-management', ['review-recipient-compatibility', 'preserve-existing-ciphertext']],
  ['key-wrap', ['review-recipient-compatibility', 'preserve-existing-key-recovery']],
  ['key-unwrap', ['review-recipient-compatibility', 'preserve-existing-key-recovery']],
  ['key-generation', ['review-key-formats-and-rotation']],
  ['key-import', ['authenticate-key-provenance', 'review-key-formats-and-rotation']],
  ['key-export', ['review-key-formats-and-rotation']],
  ['hash', ['distinguish-security-from-nonsecurity-use']],
  ['mac', ['review-mac-construction-and-key-separation']]
]);

export function operationReview(item) {
  const reasons = [];
  if (item.algorithm == null) reasons.push('unresolved-algorithm');
  if (item.possibleAlgorithmsIncomplete === true) reasons.push('incomplete-candidates');
  if (item.status === 'blocked') reasons.push('explicit-policy-block');
  else if (item.status === 'verify-context') reasons.push('policy-context-required');
  else if (item.status !== 'review') reasons.push('unknown-policy-assessment');
  if (item.possibleAlgorithmStatuses?.some(candidate => candidate.status === 'blocked')) {
    reasons.push('possible-policy-block');
  }
  if (item.algorithmRole === 'allowlist') reasons.push('allowlist-not-observed-use');
  if (!purposeRequirements.has(item.purpose)) reasons.push('unclassified-purpose');
  const requirements = [...baseline, ...(purposeRequirements.get(item.purpose) ?? ['resolve-operation-purpose'])];
  if (item.algorithmRole === 'allowlist') requirements.push('review-accepted-algorithms');
  if (item.algorithm == null) requirements.push('resolve-algorithm-and-candidates');
  if (reasons.some(reason => reason.includes('policy') || reason === 'unknown-policy-assessment')) {
    requirements.push('reconcile-active-policy');
  }
  return {
    state: reasons.length ? 'investigation-required' : 'review-required',
    reasons,
    requirements: [...new Set(requirements)],
    approvalRequired: true,
    executionAuthorized: false
  };
}

export function worklistReview({ operations, lexicalContexts, dependencies, coverage, report, rootManifestReviewOnly = false }) {
  const reasons = [];
  if (coverage.analysisIncomplete) reasons.push('analysis-incomplete');
  if (coverage.scopeLimited && !rootManifestReviewOnly) reasons.push('scope-limited');
  if (lexicalContexts.length) reasons.push('lexical-only-evidence');
  if (operations.some(item => item.review.state === 'investigation-required')) reasons.push('operation-investigation-required');
  if (!operations.length) reasons.push('no-operation-evidence');
  if (!Array.isArray(report.operations) || !Array.isArray(report.findings)) reasons.push('missing-evidence-collections');
  if (Array.isArray(report.operations) && report.operations.some(item =>
    item?.confidence !== 'static-call' || typeof item.file !== 'string' || !item.file.trim() ||
    typeof item.library !== 'string' || !item.library.trim() ||
    typeof item.method !== 'string' || !item.method.trim() ||
    !Number.isSafeInteger(item.line) || item.line < 1 ||
    !Number.isSafeInteger(item.column) || item.column < 1 ||
    (item.algorithm !== null && (typeof item.algorithm !== 'string' || !item.algorithm.trim())))) {
    reasons.push('unconfirmed-operation-evidence');
  }
  if (!report.inventory || !['dependencies', 'resolved', 'warnings'].every(field =>
    Object.hasOwn(report.inventory, field) && Array.isArray(report.inventory[field]))) {
    reasons.push('missing-dependency-inventory');
  }
  if (dependencies.some(item => !item.usageDetected)) reasons.push('dependency-usage-unconfirmed');
  const rootLockfileEvidence = Object.hasOwn(report, 'lockfilePackages') &&
    (!Array.isArray(report.lockfilePackages) || report.lockfilePackages.length > 0);
  const lockfiles = report.inventory?.lockfiles;
  const uncertainLockfiles = report.inventory != null && Object.hasOwn(report.inventory, 'lockfiles') &&
    (!Array.isArray(lockfiles) || lockfiles.some(item => !item || typeof item.file !== 'string' ||
      !item.file.trim() || !['parsed', 'superseded'].includes(item.status)));
  if (rootLockfileEvidence || report.inventory?.lockfilePackages?.length || uncertainLockfiles) {
    reasons.push('lockfile-path-review-required');
  }
  if (typeof report.policyVersion !== 'string' || !report.policyVersion.trim()) reasons.push('missing-policy-version');
  return {
    schemaVersion: '1.0',
    state: reasons.length ? 'investigation-required' : 'review-required',
    reasons,
    requirements: [
      'confirm-scope-and-report-provenance',
      ...(rootManifestReviewOnly ? ['review-root-manifest-configuration'] : []),
      'review-dependency-paths-and-versions',
      'document-target-and-compatibility',
      'record-test-evidence',
      'document-rollback-and-data-recovery',
      'obtain-explicit-maintainer-approval'
    ],
    approvalRequired: true,
    executionAuthorized: false
  };
}
