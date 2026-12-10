export type PolicyStatus = 'review' | 'verify-context' | 'blocked';
export type EvidenceStatus = PolicyStatus | 'unknown';
export type FamilyRisk = 'high' | 'elevated' | 'context-dependent' | 'unknown';
export interface ContextRule { readonly algorithm: string; readonly purpose: string; readonly status: PolicyStatus }
export interface Assessment { status: EvidenceStatus; risk?: FamilyRisk; policyContext?: string }
export interface Policy {
  readonly version: string;
  readonly statuses: Readonly<Record<string, PolicyStatus>>;
  readonly risks?: Readonly<Record<string, FamilyRisk>>;
  readonly rules?: readonly ContextRule[];
  readonly baseVersion?: string;
  readonly sha256?: string;
}
export const policy: Policy;
export interface PossibleAlgorithmStatus extends Assessment {
  algorithm: string;
}
export interface ConfiguredHashAssessment extends Assessment {
  algorithm: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512';
}
export function evaluate<T extends { algorithm: string | null; possibleAlgorithms?: readonly string[] }>(
  findings: readonly T[], activePolicy?: Policy
): (Omit<T, 'status' | 'risk' | 'policyContext' | 'possibleAlgorithmStatuses' | 'configuredHashAssessment'> & Assessment & {
  configuredHashAssessment?: ConfiguredHashAssessment;
  possibleAlgorithmStatuses?: PossibleAlgorithmStatus[];
})[];
