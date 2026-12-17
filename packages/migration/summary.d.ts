import type { Report } from '../reports/types.js';
import type { MigrationWorklist } from './evidence.js';
import type { MigrationReviewSnapshot } from './snapshot.js';
import type { MigrationDecisionRecord } from './decision.js';

export interface MigrationSummaryUnavailable {
  schemaVersion: '1.0';
  status: 'unavailable';
  approvalRequired: true;
  executionAuthorized: false;
}

export interface MigrationSummaryAvailable {
  schemaVersion: '1.0';
  status: 'available';
  provenance: 'reported' | 'incomplete';
  reviewState: 'review-required' | 'investigation-required';
  decisionStatus: 'not-provided' | 'current' | 'stale' | 'invalid';
  coverage: { analysisIncomplete: boolean; scopeLimited: boolean; rootManifestReviewOnly?: true };
  reasons: ('analysis-incomplete' | 'scope-limited' | 'lexical-only-evidence' |
    'operation-investigation-required' | 'no-operation-evidence' | 'missing-evidence-collections' |
    'missing-dependency-inventory' | 'dependency-usage-unconfirmed' | 'lockfile-path-review-required' |
    'missing-policy-version' | 'unconfirmed-operation-evidence')[];
  operations: {
    groups: number; occurrences: number; investigationGroups: number; reviewGroups: number;
    byPurpose: Record<'signature' | 'encryption' | 'keyEstablishment' | 'keyManagement' |
      'keyDerivation' | 'digest' | 'other', number>;
    byReason: Record<'unresolved-algorithm' | 'incomplete-candidates' | 'explicit-policy-block' |
      'policy-context-required' | 'unknown-policy-assessment' | 'possible-policy-block' |
      'allowlist-not-observed-use' | 'unclassified-purpose', number>;
  };
  lexical: { groups: number; occurrences: number };
  dependencies: { entries: number; usageUnconfirmedEntries: number; lockfileEntries: number };
  approvalRequired: true;
  executionAuthorized: false;
}

export type MigrationSummary = MigrationSummaryAvailable | MigrationSummaryUnavailable;
export function summarizeMigrationReview(report: Report, worklist: MigrationWorklist,
  snapshot: MigrationReviewSnapshot, record?: MigrationDecisionRecord): MigrationSummary;
