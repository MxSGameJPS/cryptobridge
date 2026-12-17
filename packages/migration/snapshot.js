import { createHash } from 'node:crypto';
import { migrationWorklist } from './evidence.js';

const fields = [
  'schemaVersion', 'scannerVersion', 'scannerBuild', 'policyVersion', 'policyBaseVersion',
  'policySha256', 'findings', 'operations', 'coverage', 'scopeExclusions', 'unsupportedFiles',
  'skipped', 'lexicalSkipped', 'semanticSkipped', 'inventory', 'limitations', 'lockfilePackages'
];
const limit = 16 * 1024 * 1024;
const digestPattern = /^[a-f0-9]{64}$/;

function validDigest(value) {
  return typeof value === 'string' && digestPattern.test(value);
}

function validVersion(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 128 && value.trim() === value;
}

function evidenceProjection(report) {
  if (!report || report.schemaVersion !== '1.1' ||
      !Array.isArray(report.findings) || !Array.isArray(report.operations)) {
    throw new TypeError('Expected a schema 1.1 evidence report');
  }
  return Object.fromEntries(fields.filter(field => Object.hasOwn(report, field))
    .map(field => [field, report[field]]));
}

function digest(domain, value) {
  const json = JSON.stringify(value);
  if (typeof json !== 'string' || Buffer.byteLength(json, 'utf8') > limit) return null;
  return createHash('sha256').update(domain).update('\0').update(json).digest('hex');
}

function reportedProvenance(report) {
  return validVersion(report.scannerVersion) && validDigest(report.scannerBuild) &&
    validVersion(report.policyVersion) && validVersion(report.policyBaseVersion) &&
    (validDigest(report.policySha256) ||
      (report.policySha256 === null && report.policyVersion === report.policyBaseVersion))
    ? 'reported' : 'incomplete';
}

export function prepareMigrationReview(report) {
  const evidence = evidenceProjection(report);
  const evidenceSha256 = digest('cryptobridge-migration-evidence-v1', evidence);
  const worklist = migrationWorklist(evidence);
  const worklistSha256 = digest('cryptobridge-migration-worklist-v1', worklist);
  const bound = evidenceSha256 !== null && worklistSha256 !== null;
  const snapshot = {
    schemaVersion: '1.0',
    status: bound ? 'bound' : 'unavailable',
    provenance: reportedProvenance(evidence),
    evidenceSha256,
    worklistSha256,
    approvalRequired: true,
    executionAuthorized: false
  };
  return { worklist, snapshot };
}

export function verifyMigrationReview(report, worklist, snapshot) {
  if (!snapshot || snapshot.status !== 'bound') return false;
  try {
    const expected = prepareMigrationReview(report).snapshot;
    return expected.status === 'bound' &&
      Object.keys(snapshot).length === Object.keys(expected).length &&
      Object.entries(expected).every(([key, value]) => Object.hasOwn(snapshot, key) && snapshot[key] === value) &&
      digest('cryptobridge-migration-worklist-v1', worklist) === expected.worklistSha256;
  } catch {
    return false;
  }
}
