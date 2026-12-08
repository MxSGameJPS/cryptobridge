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
    !coverage(value.coverage.before) || !coverage(value.coverage.after) ||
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
