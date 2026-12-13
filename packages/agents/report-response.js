import { policy } from '../policy/index.js';
import { unavailable } from './workspace.js';

const maxEvidence = 4096;
const envelope = ['schemaVersion', 'status', 'approvalRequired', 'executionAuthorized'];
const exact = (value, keys) => value !== null && typeof value === 'object' &&
  !Array.isArray(value) && Object.keys(value).length === keys.length &&
  keys.every(key => Object.hasOwn(value, key));
const count = (value, max = maxEvidence) => Number.isSafeInteger(value) && value >= 0 && value <= max;
const bool = value => typeof value === 'boolean';
const provenance = value => ['matching', 'different', 'unknown'].includes(value);

function available(value, keys) {
  return exact(value, [...envelope, ...keys]) && value.schemaVersion === '1.0' &&
    value.status === 'available' && value.approvalRequired === true && value.executionAuthorized === false;
}

function coverage(value) {
  const keys = ['analysisIncomplete', 'scopeLimited', 'publicSpkiLimited'];
  return exact(value, keys) && keys.every(key => bool(value[key])) &&
    (!value.publicSpkiLimited || value.analysisIncomplete);
}

function comparisonCoverage(value) {
  const keys = ['analysisIncomplete', 'scopeLimited', 'publicSpkiLimited', 'unreviewedExclusion'];
  return exact(value, keys) && keys.every(key => bool(value[key])) &&
    (!value.publicSpkiLimited || value.analysisIncomplete) &&
    (!value.unreviewedExclusion || value.scopeLimited);
}

function changes(value) {
  return exact(value, ['changedGroups', 'addedOccurrences', 'removedOccurrences']) &&
    count(value.changedGroups, maxEvidence * 2) && count(value.addedOccurrences) &&
    count(value.removedOccurrences) && value.changedGroups <= value.addedOccurrences + value.removedOccurrences &&
    (value.changedGroups > 0 || value.addedOccurrences + value.removedOccurrences === 0);
}

export function validateComparisonResponse(value) {
  if (!available(value, ['provenance', 'coverage', 'lexical', 'operations',
    'projectIdentityVerified', 'securityRegressionEstablished']) ||
    !exact(value.provenance, ['scanner', 'policy']) ||
    !provenance(value.provenance.scanner) || !provenance(value.provenance.policy) ||
    !exact(value.coverage, ['before', 'after']) ||
    !comparisonCoverage(value.coverage.before) || !comparisonCoverage(value.coverage.after) ||
    !changes(value.lexical) || !changes(value.operations) ||
    value.lexical.addedOccurrences + value.operations.addedOccurrences > maxEvidence ||
    value.lexical.removedOccurrences + value.operations.removedOccurrences > maxEvidence ||
    value.projectIdentityVerified !== false || value.securityRegressionEstablished !== false) return unavailable();
  return value;
}

export function validatePolicyResponse(value, activePolicy = policy) {
  if (!available(value, ['policySource', 'policyVersion', 'reportedPolicyMatches', 'outcome',
    'counts', 'coverage', 'reportAuthenticityVerified', 'sourceRevalidated']) ||
    value.policySource !== (activePolicy.sha256 ? 'operator' : 'built-in') ||
    value.policyVersion !== activePolicy.version || !bool(value.reportedPolicyMatches) ||
    value.reportAuthenticityVerified !== false || value.sourceRevalidated !== false ||
    !coverage(value.coverage)) return unavailable();
  const { counts } = value;
  const keys = ['operations', 'blocked', 'possibleBlocked', 'unresolved', 'lexicalOnly'];
  if (!exact(counts, keys) || !keys.every(key => count(counts[key])) ||
    counts.operations + counts.lexicalOnly > maxEvidence ||
    counts.blocked > counts.operations || counts.unresolved > counts.operations ||
    counts.possibleBlocked > counts.unresolved ||
    value.outcome !== (counts.blocked > 0 ? 'blocked' : 'inconclusive')) return unavailable();
  return value;
}

const reviewReasons = ['analysis-incomplete', 'scope-limited', 'lexical-only-evidence',
  'operation-investigation-required', 'no-operation-evidence', 'missing-evidence-collections',
  'missing-dependency-inventory', 'dependency-usage-unconfirmed', 'lockfile-path-review-required',
  'missing-policy-version', 'unconfirmed-operation-evidence'];
const operationReasons = ['unresolved-algorithm', 'incomplete-candidates', 'explicit-policy-block',
  'policy-context-required', 'unknown-policy-assessment', 'possible-policy-block',
  'allowlist-not-observed-use', 'unclassified-purpose'];
const purposes = ['signature', 'encryption', 'keyEstablishment', 'keyManagement', 'keyDerivation', 'digest', 'other'];
const migrationLimit = 1024 * 1024;
const migrationCount = value => count(value, migrationLimit);
const sum = values => values.reduce((total, value) => total + value, 0);

function migrationCounts(value, keys) {
  return exact(value, keys) && keys.every(key => migrationCount(value[key]));
}

export function validateMigrationResponse(value) {
  if (!available(value, ['provenance', 'reviewState', 'decisionStatus', 'coverage', 'reasons',
    'operations', 'lexical', 'dependencies']) ||
    !['reported', 'incomplete'].includes(value.provenance) ||
    !['not-provided', 'current', 'stale', 'invalid'].includes(value.decisionStatus) ||
    !exact(value.coverage, Object.hasOwn(value.coverage ?? {}, 'rootManifestReviewOnly')
      ? ['analysisIncomplete', 'scopeLimited', 'rootManifestReviewOnly'] : ['analysisIncomplete', 'scopeLimited']) ||
    (Object.hasOwn(value.coverage ?? {}, 'rootManifestReviewOnly') &&
      (value.coverage.rootManifestReviewOnly !== true || !value.coverage.scopeLimited || value.coverage.analysisIncomplete)) ||
    !Object.values(value.coverage).every(bool) ||
    !Array.isArray(value.reasons) || value.reasons.length > reviewReasons.length ||
    !value.reasons.every((reason, index) => reviewReasons.includes(reason) &&
      (index === 0 || reviewReasons.indexOf(reason) > reviewReasons.indexOf(value.reasons[index - 1]))) ||
    value.reviewState !== (value.reasons.length ? 'investigation-required' : 'review-required')) return unavailable();

  const { operations, lexical, dependencies } = value;
  const operationCounts = ['groups', 'occurrences', 'investigationGroups', 'reviewGroups'];
  if (!exact(operations, [...operationCounts, 'byPurpose', 'byReason']) ||
    !operationCounts.every(key => migrationCount(operations[key])) ||
    !migrationCounts(operations.byPurpose, purposes) ||
    !migrationCounts(operations.byReason, operationReasons) ||
    !migrationCounts(lexical, ['groups', 'occurrences']) ||
    !migrationCounts(dependencies, ['entries', 'usageUnconfirmedEntries', 'lockfileEntries']) ||
    operations.groups > operations.occurrences ||
    (operations.groups === 0) !== (operations.occurrences === 0) ||
    operations.investigationGroups + operations.reviewGroups !== operations.groups ||
    sum(Object.values(operations.byPurpose)) !== operations.groups ||
    Object.values(operations.byReason).some(n => n > operations.investigationGroups) ||
    sum(Object.values(operations.byReason)) < operations.investigationGroups ||
    lexical.groups > lexical.occurrences ||
    (lexical.groups === 0) !== (lexical.occurrences === 0) ||
    dependencies.usageUnconfirmedEntries > dependencies.entries) return unavailable();

  const requiredReasons = {
    'analysis-incomplete': value.coverage.analysisIncomplete,
    'scope-limited': value.coverage.scopeLimited && value.coverage.rootManifestReviewOnly !== true,
    'lexical-only-evidence': lexical.groups > 0,
    'operation-investigation-required': operations.investigationGroups > 0,
    'no-operation-evidence': operations.groups === 0,
    'missing-evidence-collections': false,
    'dependency-usage-unconfirmed': dependencies.usageUnconfirmedEntries > 0
  };
  if (!Object.entries(requiredReasons).every(([reason, required]) =>
    value.reasons.includes(reason) === required) ||
    (dependencies.lockfileEntries > 0 && !value.reasons.includes('lockfile-path-review-required')) ||
    (value.provenance === 'reported' && value.reasons.includes('missing-policy-version'))) return unavailable();
  return value;
}
