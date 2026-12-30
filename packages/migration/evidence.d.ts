import type { FileRole, LexicalContext } from '../scanner/index.js';
import type { DependencyKind } from '../inventory/graph.js';
import type { Report } from '../reports/types.js';
import type { EvidenceStatus, PossibleAlgorithmStatus, FamilyRisk, ConfiguredHashAssessment } from '../policy/index.js';
import type { ReviewRequirements, WorklistReview } from './review.js';
export type { ReviewRequirements, WorklistReview } from './review.js';
export interface OperationReview {
  file: string; library: string; method: string; purpose: string; algorithm: string | null;
  status: EvidenceStatus | undefined;
  risk?: FamilyRisk;
  policyContext?: string;
  configuredHashAssessment?: ConfiguredHashAssessment;
  algorithmRole?: 'allowlist';
  parameters?: { parameterSetIdentifier?: string; modulusLength?: number; divisorLength?: number; rsaPadding?: 'RSA_PKCS1_PADDING' | 'RSA_PKCS1_OAEP_PADDING' | 'RSA_NO_PADDING'; jweSuite?: string; joseAlgorithm?: string; curve?: 'P-256' | 'nistp256' | 'nistp384' | 'nistp521'; configuredHash?: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512' | 'MD5'; rsaScheme?: 'RSA-PSS' | 'RSA-OAEP' | 'RSASSA-PKCS1-v1_5' };
  possibleAlgorithms?: string[];
  possibleAlgorithmsIncomplete?: boolean;
  possibleAlgorithmStatuses?: PossibleAlgorithmStatus[];
  priority: 'investigate' | 'policy-review' | 'review';
  review: ReviewRequirements;
  action: string; locations: { line: number; column: number }[]; approvalRequired: true;
}
export interface MigrationWorklist {
  operations: OperationReview[]; lexicalOnly: string[];
  lexicalContexts: { algorithm: string; context: LexicalContext; fileRole: FileRole | 'unknown'; count: number }[];
  dependencies: (
    { name: string; location: string; version?: string; source: 'lockfile-resolution'; usageDetected: boolean; action: string } |
    { name: string; range: string; section: DependencyKind; workspace?: string; location: string; source: 'manifest'; usageDetected: boolean; action: string }
  )[];
  lockfilePackages?: { name: string; version: string; file: 'yarn.lock' | 'pnpm-lock.yaml' | 'bun.lock'; action: string }[];
  review: WorklistReview;
  incomplete: boolean; analysisIncomplete: boolean; scopeLimited: boolean; rootManifestReviewOnly?: true; note: string;
}
export function migrationWorklist(report: Partial<Report>): MigrationWorklist;
