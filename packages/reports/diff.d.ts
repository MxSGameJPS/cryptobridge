import type { LexicalContext, FileRole } from '../scanner/index.js';
import type { Report } from './types.js';
export interface EvidenceChange {
  file: string; algorithm: string | null; library: string | null; method: string | null; purpose: string | null;
  context?: LexicalContext;
  fileRole?: FileRole;
  algorithmRole?: 'allowlist';
  parameters?: { parameterSetIdentifier?: string; modulusLength?: number; divisorLength?: number; rsaPadding?: 'RSA_PKCS1_PADDING' | 'RSA_PKCS1_OAEP_PADDING' | 'RSA_NO_PADDING'; jweSuite?: string; joseAlgorithm?: string; curve?: 'P-256' | 'secp256k1' | 'nistp256' | 'nistp384' | 'nistp521'; configuredHash?: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512' | 'MD5'; rsaScheme?: 'RSA-PSS' | 'RSA-OAEP' | 'RSASSA-PKCS1-v1_5' };
  possibleAlgorithms?: string[];
  possibleAlgorithmsIncomplete?: boolean;
  previous: number; current: number; change: number;
}
export interface ReportComparison {
  warnings: string[]; scopeWarnings: string[]; lexicalChanges: EvidenceChange[]; operationChanges: EvidenceChange[]; note: string;
}
export function compareReports(before: Report, after: Report): ReportComparison;
export function readReport(path: string): Promise<unknown>;
