export type PolicyStatus = 'review' | 'verify-context' | 'blocked';
export type EvidenceStatus = PolicyStatus | 'unknown';
export interface Policy {
  readonly version: string;
  readonly statuses: Readonly<Record<string, PolicyStatus>>;
  readonly baseVersion?: string;
  readonly sha256?: string;
}
export const policy: Policy;
export function evaluate<T extends { algorithm: string | null }>(
  findings: readonly T[], activePolicy?: Policy
): (Omit<T, 'status'> & { status: EvidenceStatus })[];
