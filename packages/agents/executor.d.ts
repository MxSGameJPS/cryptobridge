import type { RegisteredReport, ReportWorkspace } from './workspace.js';
import type { MigrationSummary } from '../migration/summary.js';

export interface ReportComparisonCounts {
  changedGroups: number;
  addedOccurrences: number;
  removedOccurrences: number;
}
export interface ReportComparisonCoverage {
  analysisIncomplete: boolean;
  scopeLimited: boolean;
  publicSpkiLimited: boolean;
}
export type ReportComparisonSummary = {
  schemaVersion: '1.0';
  approvalRequired: true;
  executionAuthorized: false;
} & ({ status: 'unavailable' } | {
  status: 'available';
  provenance: { scanner: 'matching' | 'different' | 'unknown'; policy: 'matching' | 'different' | 'unknown' };
  coverage: { before: ReportComparisonCoverage; after: ReportComparisonCoverage };
  lexical: ReportComparisonCounts;
  operations: ReportComparisonCounts;
  projectIdentityVerified: false;
  securityRegressionEstablished: false;
});

export interface ReportExecutor extends ReportWorkspace {
  readReviewSummary(id: string, signal?: AbortSignal): Promise<MigrationSummary>;
  compareReportSummaries(beforeId: string, afterId: string, signal?: AbortSignal): Promise<ReportComparisonSummary>;
}
export function createReportExecutor(root: string, options: {
  reports: readonly RegisteredReport[];
  timeoutMs?: number;
}): Promise<Readonly<ReportExecutor>>;
