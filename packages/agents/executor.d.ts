import type { RegisteredReport, ReportWorkspace } from './workspace.js';
import type { MigrationSummary } from '../migration/summary.js';

export interface ReportExecutor extends ReportWorkspace {
  readReviewSummary(id: string, signal?: AbortSignal): Promise<MigrationSummary>;
}
export function createReportExecutor(root: string, options: {
  reports: readonly RegisteredReport[];
  timeoutMs?: number;
}): Promise<Readonly<ReportExecutor>>;
