import type { Report } from '../reports/types.js';
import type { MigrationWorklist } from './evidence.js';

export interface MigrationReviewSnapshot {
  schemaVersion: '1.0';
  status: 'bound' | 'unavailable';
  provenance: 'reported' | 'incomplete';
  evidenceSha256: string | null;
  worklistSha256: string | null;
  approvalRequired: true;
  executionAuthorized: false;
}
export interface PreparedMigrationReview {
  worklist: MigrationWorklist;
  snapshot: MigrationReviewSnapshot;
}
export function prepareMigrationReview(report: Report): PreparedMigrationReview;
export function verifyMigrationReview(report: Report, worklist: MigrationWorklist, snapshot: MigrationReviewSnapshot): boolean;
