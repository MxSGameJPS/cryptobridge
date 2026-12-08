import type { RegisteredReport, ReportWorkspace } from './workspace.js';
import type { MigrationSummary } from '../migration/summary.js';
import type { Cbom } from '../reports/cbom.js';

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

export type ReportPolicySummary = {
  schemaVersion: '1.0';
  approvalRequired: true;
  executionAuthorized: false;
} & ({ status: 'unavailable' } | {
  status: 'available';
  policySource: 'built-in' | 'operator';
  policyVersion: string;
  reportedPolicyMatches: boolean;
  outcome: 'blocked' | 'inconclusive';
  counts: { operations: number; blocked: number; possibleBlocked: number; unresolved: number; lexicalOnly: number };
  coverage: ReportComparisonCoverage;
  reportAuthenticityVerified: false;
  sourceRevalidated: false;
});

export type ReportCbomExport = {
  schemaVersion: '1.0';
  approvalRequired: true;
  executionAuthorized: false;
} & ({ status: 'unavailable' } | {
  status: 'available';
  format: 'cyclonedx-json';
  cbom: Cbom;
  reportAuthenticityVerified: false;
  sourceRevalidated: false;
});

export interface ReportExecutor extends ReportWorkspace {
  readonly cbomExportEnabled: boolean;
  exportReportCbom(id: string, signal?: AbortSignal): Promise<ReportCbomExport>;
  checkReportPolicy(id: string, signal?: AbortSignal): Promise<ReportPolicySummary>;
  readReviewSummary(id: string, signal?: AbortSignal): Promise<MigrationSummary>;
  compareReportSummaries(beforeId: string, afterId: string, signal?: AbortSignal): Promise<ReportComparisonSummary>;
}
export function createReportExecutor(root: string, options: {
  reports: readonly RegisteredReport[];
  timeoutMs?: number;
  policyPath?: string;
  cbomReportIds?: readonly string[];
}): Promise<Readonly<ReportExecutor>>;
