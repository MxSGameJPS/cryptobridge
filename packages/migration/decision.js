import { createHash } from 'node:crypto';
import { verifyMigrationReview } from './snapshot.js';

const decisions = new Set(['defer', 'request-changes', 'recommend-review']);
const kinds = new Set(['test-evidence', 'rollback-plan', 'compatibility-review', 'key-lifecycle-review']);
const inputFields = ['reviewerId', 'reviewedAt', 'decision', 'artifacts'];
const recordFields = ['schemaVersion', ...inputFields, 'evidenceSha256', 'worklistSha256',
  'approvalRequired', 'executionAuthorized', 'recordSha256'];
const sha256 = /^[a-f0-9]{64}$/;
const identifier = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;

function exactFields(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function matches(value, pattern) {
  return typeof value === 'string' && pattern.test(value);
}

function timestamp(value) {
  if (!matches(value, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/)) return false;
  const time = new Date(value);
  return Number.isFinite(time.getTime()) && time.toISOString() === value;
}

function normalizeInput(input) {
  if (!exactFields(input, inputFields)) throw new TypeError('Invalid migration decision metadata');
  const { reviewerId, reviewedAt, decision, artifacts: source } = input;
  if (!matches(reviewerId, identifier) || !timestamp(reviewedAt) ||
      !decisions.has(decision) || !Array.isArray(source)) {
    throw new TypeError('Invalid migration decision metadata');
  }
  const count = source.length;
  if (!Number.isSafeInteger(count) || count < 0 || count > 32) {
    throw new TypeError('Invalid migration decision metadata');
  }
  const seen = new Set();
  const artifacts = [];
  for (let index = 0; index < count; index++) {
    if (!Object.hasOwn(source, index)) throw new TypeError('Invalid migration artifact reference');
    const artifact = source[index];
    if (!exactFields(artifact, ['kind', 'id', 'sha256'])) {
      throw new TypeError('Invalid migration artifact reference');
    }
    const { kind, id, sha256: hash } = artifact;
    if (!kinds.has(kind) || !matches(id, identifier) || !matches(hash, sha256)) {
      throw new TypeError('Invalid migration artifact reference');
    }
    const identity = JSON.stringify([kind, id]);
    if (seen.has(identity)) throw new TypeError('Duplicate migration artifact reference');
    seen.add(identity);
    artifacts.push({ kind, id, sha256: hash });
  }
  return { reviewerId, reviewedAt, decision, artifacts };
}

function eligible(input, worklist, snapshot) {
  if (input.decision !== 'recommend-review') return true;
  return snapshot.provenance === 'reported' && worklist.review.state === 'review-required' &&
    [...kinds].every(kind =>
      input.artifacts.some(artifact => artifact.kind === kind));
}

function payload(input, evidenceSha256, worklistSha256) {
  return {
    schemaVersion: '1.0',
    ...input,
    evidenceSha256,
    worklistSha256,
    approvalRequired: true,
    executionAuthorized: false
  };
}

function recordDigest(value) {
  return createHash('sha256').update('cryptobridge-migration-decision-v1').update('\0')
    .update(JSON.stringify(value)).digest('hex');
}

export function recordMigrationDecision(report, worklist, snapshot, input) {
  if (!verifyMigrationReview(report, worklist, snapshot)) throw new Error('Migration snapshot does not match evidence');
  const normalized = normalizeInput(input);
  if (!eligible(normalized, worklist, snapshot)) throw new Error('Migration recommendation requires reviewable evidence and artifact references');
  const record = payload(normalized, snapshot.evidenceSha256, snapshot.worklistSha256);
  return { ...record, recordSha256: recordDigest(record) };
}

function assessment(status) {
  return { status, artifactsVerified: false, approvalRequired: true, executionAuthorized: false };
}

export function assessMigrationDecision(report, worklist, snapshot, record) {
  try {
    if (!verifyMigrationReview(report, worklist, snapshot) ||
        !exactFields(record, recordFields) || record.schemaVersion !== '1.0' ||
        record.approvalRequired !== true || record.executionAuthorized !== false ||
        !matches(record.evidenceSha256, sha256) || !matches(record.worklistSha256, sha256) ||
        !matches(record.recordSha256, sha256)) return assessment('invalid');
    const normalized = normalizeInput(Object.fromEntries(inputFields.map(field => [field, record[field]])));
    const expected = payload(normalized, record.evidenceSha256, record.worklistSha256);
    if (recordDigest(expected) !== record.recordSha256) return assessment('invalid');
    if (record.evidenceSha256 !== snapshot.evidenceSha256 || record.worklistSha256 !== snapshot.worklistSha256) {
      return assessment('stale');
    }
    return assessment(eligible(normalized, worklist, snapshot) ? 'current' : 'invalid');
  } catch {
    return assessment('invalid');
  }
}

export function verifyMigrationArtifacts(report, worklist, snapshot, record, supplied) {
  const decision = assessMigrationDecision(report, worklist, snapshot, record);
  const result = (status, verified = 0) => ({
    status, verified, approvalRequired: true, executionAuthorized: false
  });
  if (decision.status !== 'current') return result(decision.status);
  if (!Array.isArray(supplied) || supplied.length !== record.artifacts.length ||
      supplied.length === 0 || supplied.length > 32) return result('unverified');
  const references = new Map(record.artifacts.map(item => [JSON.stringify([item.kind, item.id]), item.sha256]));
  let total = 0;
  for (let index = 0; index < supplied.length; index++) {
    if (!Object.hasOwn(supplied, index)) return result('invalid');
    const item = supplied[index];
    if (!exactFields(item, ['kind', 'id', 'bytes'])) return result('invalid');
    const { kind, id, bytes } = item;
    if (!matches(id, identifier) || !kinds.has(kind) ||
        !(bytes instanceof Uint8Array) || !(bytes.buffer instanceof ArrayBuffer) ||
        bytes.byteLength > 4 * 1024 * 1024) return result('invalid');
    const key = JSON.stringify([kind, id]);
    const expected = references.get(key);
    if (!expected) return result('invalid');
    total += bytes.byteLength;
    if (total > 16 * 1024 * 1024) return result('invalid');
    const digest = createHash('sha256').update(Buffer.from(bytes)).digest('hex');
    if (digest !== expected) return result('mismatch');
    references.delete(key);
  }
  return references.size ? result('unverified') : result('verified', supplied.length);
}
