export interface MigrationAdvice {
  algorithm: string;
  action: string;
  approvalRequired: true;
  steps: string[];
}
export function plan(findings: readonly { algorithm: string }[]): MigrationAdvice[];
