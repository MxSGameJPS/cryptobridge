import { verifyMigrationReview } from './snapshot.js';
import { assessMigrationDecision } from './decision.js';

const reasonCodes = [
  'analysis-incomplete', 'scope-limited', 'lexical-only-evidence',
  'operation-investigation-required', 'no-operation-evidence',
  'missing-evidence-collections', 'missing-dependency-inventory',
  'dependency-usage-unconfirmed', 'lockfile-path-review-required',
  'missing-policy-version', 'unconfirmed-operation-evidence'
];
const operationReasonCodes = [
  'unresolved-algorithm', 'incomplete-candidates', 'explicit-policy-block',
  'policy-context-required', 'unknown-policy-assessment', 'possible-policy-block',
  'allowlist-not-observed-use', 'unclassified-purpose'
];
const purposes = new Map([
  ['signature', 'signature'], ['verification', 'signature'],
  ['signature-digest', 'signature'], ['verification-digest', 'signature'],
  ['encryption', 'encryption'], ['decryption', 'encryption'],
  ['key-agreement', 'keyEstablishment'], ['encapsulation', 'keyEstablishment'],
  ['decapsulation', 'keyEstablishment'], ['key-management', 'keyManagement'],
  ['key-wrap', 'keyManagement'], ['key-unwrap', 'keyManagement'],
  ['key-generation', 'keyManagement'], ['key-import', 'keyManagement'], ['key-export', 'keyManagement'],
  ['key-derivation', 'keyDerivation'], ['password-hashing', 'keyDerivation'],
  ['password-verification', 'keyDerivation'], ['salt-generation', 'keyDerivation'], ['hash', 'digest'], ['mac', 'digest']
]);

function unavailable() {
  return { schemaVersion: '1.0', status: 'unavailable', approvalRequired: true, executionAuthorized: false };
}

function countOperations(worklist) {
  const result = {
    groups: worklist.operations.length, occurrences: 0,
    investigationGroups: 0, reviewGroups: 0,
    byPurpose: { signature: 0, encryption: 0, keyEstablishment: 0, keyManagement: 0,
      keyDerivation: 0, digest: 0, other: 0 },
    byReason: Object.fromEntries(operationReasonCodes.map(code => [code, 0]))
  };
  for (const item of worklist.operations) {
    result.occurrences += item.locations.length;
    if (item.review.state === 'investigation-required') result.investigationGroups++;
    else result.reviewGroups++;
    result.byPurpose[purposes.get(item.purpose) ?? 'other']++;
    for (const code of operationReasonCodes) {
      if (item.review.reasons.includes(code)) result.byReason[code]++;
    }
  }
  return result;
}

export function summarizeMigrationReview(report, worklist, snapshot, record) {
  try {
    if (!verifyMigrationReview(report, worklist, snapshot)) return unavailable();
    const decision = record === undefined ? 'not-provided' :
      assessMigrationDecision(report, worklist, snapshot, record).status;
    const summary = {
      schemaVersion: '1.0',
      status: 'available',
      provenance: snapshot.provenance === 'reported' ? 'reported' : 'incomplete',
      reviewState: worklist.review.state === 'review-required' ? 'review-required' : 'investigation-required',
      decisionStatus: decision,
      coverage: {
        analysisIncomplete: worklist.analysisIncomplete === true,
        scopeLimited: worklist.scopeLimited === true,
        ...(worklist.rootManifestReviewOnly === true ? { rootManifestReviewOnly: true } : {})
      },
      reasons: reasonCodes.filter(code => worklist.review.reasons.includes(code)),
      operations: countOperations(worklist),
      lexical: {
        groups: worklist.lexicalContexts.length,
        occurrences: worklist.lexicalContexts.reduce((sum, item) => sum + item.count, 0)
      },
      dependencies: {
        entries: worklist.dependencies.length,
        usageUnconfirmedEntries: worklist.dependencies.filter(item => item.usageDetected !== true).length,
        lockfileEntries: worklist.lockfilePackages?.length ?? 0
      },
      approvalRequired: true,
      executionAuthorized: false
    };
    return Buffer.byteLength(JSON.stringify(summary), 'utf8') <= 4096 ? summary : unavailable();
  } catch {
    return unavailable();
  }
}
