export type PolicyStatus = 'review' | 'verify-context' | 'blocked';
export type EvidenceStatus = PolicyStatus | 'unknown';
export interface Policy {
  readonly version: string;
  readonly statuses: Readonly<Record<string, PolicyStatus>>;
  readonly baseVersion?: string;
  readonly sha256?: string;
}
export const policy: Policy;
export interface PossibleAlgorithmStatus {
  algorithm: string;
  status: EvidenceStatus;
}
export function evaluate<T extends { algorithm: string | null; possibleAlgorithms?: readonly string[] }>(
  findings: readonly T[], activePolicy?: Policy
): (Omit<T, 'status' | 'possibleAlgorithmStatuses'> & {
  status: EvidenceStatus;
  possibleAlgorithmStatuses?: PossibleAlgorithmStatus[];
})[];
