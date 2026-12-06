import type { Report } from '../reports/types.js';
import type { EvidenceStatus } from '../policy/index.js';
export interface OperationReview {
  file: string; library: string; method: string; purpose: string; algorithm: string | null;
  status: EvidenceStatus | undefined;
  priority: 'investigate' | 'policy-review' | 'review';
  action: string; locations: { line: number; column: number }[]; approvalRequired: true;
}
export interface MigrationWorklist {
  operations: OperationReview[]; lexicalOnly: string[];
  dependencies: { name: string; location: string; action: string }[];
  incomplete: boolean; note: string;
}
export function migrationWorklist(report: Partial<Report>): MigrationWorklist;
