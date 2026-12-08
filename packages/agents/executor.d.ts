import type { RegisteredReport, ReportWorkspace } from './workspace.js';

export function createReportExecutor(root: string, options: {
  reports: readonly RegisteredReport[];
  timeoutMs?: number;
}): Promise<Readonly<ReportWorkspace>>;
