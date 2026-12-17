import type { MigrationSummary } from '../migration/summary.js';

export interface RegisteredReport {
  id: string;
  path: string;
}
export interface ReportWorkspace {
  readReviewSummary(id: string): Promise<MigrationSummary>;
}
export function createReportWorkspace(root: string, options: {
  reports: readonly RegisteredReport[];
}): Promise<Readonly<ReportWorkspace>>;
