import type { Report } from '../reports/types.js';
import type { MigrationWorklist } from './evidence.js';
import type { MigrationReviewSnapshot } from './snapshot.js';

export type MigrationDecision = 'defer' | 'request-changes' | 'recommend-review';
export type MigrationArtifactKind = 'test-evidence' | 'rollback-plan' | 'compatibility-review' | 'key-lifecycle-review';

export interface MigrationArtifactReference {
  kind: MigrationArtifactKind;
  id: string;
  sha256: string;
}
export interface MigrationDecisionInput {
  reviewerId: string;
  reviewedAt: string;
  decision: MigrationDecision;
  artifacts: readonly MigrationArtifactReference[];
}
export interface MigrationDecisionRecord extends MigrationDecisionInput {
  schemaVersion: '1.0';
  artifacts: MigrationArtifactReference[];
  evidenceSha256: string;
  worklistSha256: string;
  recordSha256: string;
  approvalRequired: true;
  executionAuthorized: false;
}
export interface MigrationDecisionAssessment {
  status: 'current' | 'stale' | 'invalid';
  artifactsVerified: false;
  approvalRequired: true;
  executionAuthorized: false;
}
export function recordMigrationDecision(report: Report, worklist: MigrationWorklist,
  snapshot: MigrationReviewSnapshot, input: MigrationDecisionInput): MigrationDecisionRecord;
export function assessMigrationDecision(report: Report, worklist: MigrationWorklist,
  snapshot: MigrationReviewSnapshot, record: MigrationDecisionRecord): MigrationDecisionAssessment;

export interface MigrationArtifactBytes {
  kind: MigrationArtifactKind;
  id: string;
  bytes: Uint8Array;
}
export interface MigrationArtifactVerification {
  status: 'verified' | 'unverified' | 'mismatch' | 'stale' | 'invalid';
  verified: number;
  approvalRequired: true;
  executionAuthorized: false;
}
export function verifyMigrationArtifacts(report: Report, worklist: MigrationWorklist,
  snapshot: MigrationReviewSnapshot, record: MigrationDecisionRecord,
  supplied: readonly MigrationArtifactBytes[]): MigrationArtifactVerification;
