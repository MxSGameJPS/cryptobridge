export type PolicyStatus = 'review' | 'verify-context' | 'blocked';
export type EvidenceStatus = PolicyStatus | 'unknown';
export type FamilyRisk = 'high' | 'elevated' | 'context-dependent' | 'unknown';
export interface ContextRule { readonly algorithm: string; readonly purpose: string; readonly status: PolicyStatus }
export interface Assessment { status: EvidenceStatus; risk?: FamilyRisk; policyContext?: string }
export type RsaPadding = 'RSA_PKCS1_PADDING' | 'RSA_PKCS1_OAEP_PADDING' | 'RSA_NO_PADDING';
export type ParameterRule =
  | { readonly algorithm: 'RSA' | 'DSA'; readonly purpose: 'key-generation'; readonly minModulusLength: number }
  | { readonly algorithm: 'RSA'; readonly purpose: 'encryption' | 'decryption'; readonly allowedRsaPadding: readonly RsaPadding[] };
export interface ParameterAssessment {
  parameter: 'modulusLength' | 'rsaPadding';
  status: 'meets-rule' | 'blocked' | 'unknown';
}
export interface Policy {
  readonly version: string;
  readonly statuses: Readonly<Record<string, PolicyStatus>>;
  readonly risks?: Readonly<Record<string, FamilyRisk>>;
  readonly rules?: readonly ContextRule[];
  readonly parameterRules?: readonly ParameterRule[];
  readonly baseVersion?: string;
  readonly sha256?: string;
}
export const policy: Policy;
export interface PossibleAlgorithmStatus extends Assessment {
  algorithm: string;
}
export interface ConfiguredHashAssessment extends Assessment {
  algorithm: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512' | 'MD5';
}
export function evaluate<T extends { algorithm: string | null; possibleAlgorithms?: readonly string[] }>(
  findings: readonly T[], activePolicy?: Policy
): (Omit<T, 'status' | 'risk' | 'policyContext' | 'possibleAlgorithmStatuses' | 'configuredHashAssessment' | 'parameterAssessment'> & Assessment & {
  configuredHashAssessment?: ConfiguredHashAssessment;
  parameterAssessment?: ParameterAssessment;
  possibleAlgorithmStatuses?: PossibleAlgorithmStatus[];
})[];
