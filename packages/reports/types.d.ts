import type { Finding, Operation, Coverage, ScopeExclusion, UnsupportedFile } from '../scanner/index.js';
import type { EvidenceStatus, PossibleAlgorithmStatus, FamilyRisk, ConfiguredHashAssessment, ParameterAssessment } from '../policy/index.js';
import type { Inventory } from '../inventory/index.js';

export interface Report {
  schemaVersion: '1.1';
  policyVersion: string;
  scannerVersion?: string;
  scannerBuild?: string;
  policyBaseVersion?: string;
  policySha256?: string | null;
  findings: (Finding & { status?: EvidenceStatus; risk?: FamilyRisk; policyContext?: string })[];
  operations: (Operation & { status?: EvidenceStatus; risk?: FamilyRisk; policyContext?: string; possibleAlgorithmStatuses?: PossibleAlgorithmStatus[]; configuredHashAssessment?: ConfiguredHashAssessment; parameterAssessment?: ParameterAssessment })[];
  coverage?: Coverage;
  scopeExclusions?: ScopeExclusion[];
  unsupportedFiles?: UnsupportedFile[];
  skipped?: string[];
  lexicalSkipped?: { file: string; reason: string }[];
  semanticSkipped?: { file: string; reason: string; libraries?: string[] }[];
  inventory?: Inventory;
  callSites?: number;
  blockedOperations?: (Operation & { status: 'blocked'; configuredHashAssessment?: ConfiguredHashAssessment; parameterAssessment?: ParameterAssessment })[];
  possibleBlockedOperations?: (Operation & { status?: EvidenceStatus; possibleAlgorithmStatuses?: PossibleAlgorithmStatus[] })[];
  check?: {
    mode: 'strict' | 'investigative';
    incomplete: boolean;
    scopeLimited?: boolean;
    unresolvedOperations: number;
    unresolvedParameters?: number;
    explainedWrapperBodies?: number;
    lexicalOnlyFindings: number;
    advisoryCommentFindings?: number;
    gateLexicalFindings?: number;
    unreviewedExclusions?: number;
    lexicalOnlyFamilies: string[];
    outcome: 'blocked' | 'inconclusive' | 'no-violation-detected';
  };
  limitations?: string;
}
