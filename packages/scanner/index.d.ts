export interface SourceLocation { file: string; line: number; column: number }
export type LexicalContext = 'comment' | 'string' | 'identifier' | 'code' | 'unknown';
export type FileRole = 'source' | 'test' | 'declaration' | 'markup' | 'configuration';
export interface ScopeExclusion { path: string; reason: 'symbolic-link' | 'explicit' | 'infrastructure' | 'generated-directory' | 'test-source' | 'restricted-profile' }
export interface UnsupportedFile { file: string; extension: string; kind: 'source-format' | 'configuration' }
export interface ScanOptions { exclude?: string[]; includeTests?: boolean; maxDurationMs?: number; maxEntries?: number; maxEnumeratedEntries?: number; maxOperations?: number; onProgress?: (progress: ScanProgress) => void }
export interface ScanProgress { phase: 'read' | 'analyze'; done: number; total?: number }
export interface Finding extends SourceLocation {
  algorithm: string; confidence: 'lexical'; context?: LexicalContext; fileRole?: FileRole;
}
export interface Operation extends SourceLocation {
  algorithm: string | null;
  algorithmColumn?: number | null;
  algorithmLocation?: { line: number; column: number };
  possibleAlgorithms?: string[];
  possibleAlgorithmsIncomplete?: boolean;
  confidence: 'static-call';
  library: string;
  method: string;
  purpose: string;
  algorithmRole?: 'allowlist';
  parameters?: { parameterSetIdentifier?: string; modulusLength?: number; divisorLength?: number; rsaPadding?: 'RSA_PKCS1_PADDING' | 'RSA_PKCS1_OAEP_PADDING' | 'RSA_NO_PADDING'; jweSuite?: string; joseAlgorithm?: string; curve?: 'P-256' | 'secp256k1' | 'nistp256' | 'nistp384' | 'nistp521'; configuredHash?: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512' | 'MD5'; rsaScheme?: 'RSA-PSS' | 'RSA-OAEP' | 'RSASSA-PKCS1-v1_5' };
  valueSources?: string[];
  /** Present only for operations of version-checked library adapters. */
  libraryVersion?: { status: 'verified'; version?: string; versions?: string[] } | { status: 'unverified' };
  /** Present when one call yields several operations; index starts at 1. */
  part?: { index: number; total: number };
  /** The part may not run; its algorithm is only a candidate. */
  conditional?: true;
  wrapperTrace?: SourceLocation[];
  closedWrapperCaller?: SourceLocation;
}
export interface AuxiliaryOperation extends SourceLocation {
  library: string;
  method: string;
  category: 'randomness' | 'identifier' | 'constant-time-comparison' | 'prime-utility' | 'certificate' | 'unverified-decoding' | 'tls';
  parameters?: { minVersion?: string; maxVersion?: string; ciphers?: string };
}
export interface Coverage {
  filesRead: number; filesParsed: number; entriesVisited: number;
  excludedDirectories: number; symbolicLinks: number; truncated: boolean; sourceBytes: number;
  unsupportedSources?: number; configurationFiles?: number; otherFiles?: number;
  timeLimitReached?: boolean;
  entryLimitReached?: boolean;
  entriesEnumerated?: number;
  enumerationLimitReached?: boolean;
  resolver?: { contextsBuilt: number; contextHits: number; literalHits: number; literalEntries: number; peakCachedContexts: number; publicSpkiAttempts?: number; publicSpkiContextLimitHits?: number; publicSpkiScanLimitHits?: number; publicSpkiParserCalls?: number; publicSpkiMemoHits?: number; publicSpkiMemoEntries?: number };
}
export interface SemanticSkip {
  file: string; reason: string; libraries?: string[];
  suspectedTerms?: string[];
  nativeCalls?: { library: string; method: string; line: number; column: number }[];
  nativeCallLimitReached?: true;
}
export interface ScanResult {
  findings: Finding[];
  operations: Operation[];
  auxiliaryOperations: AuxiliaryOperation[];
  auxiliaryOperationsTruncated: boolean;
  skipped: string[];
  lexicalSkipped: { file: string; reason: string }[];
  semanticSkipped: SemanticSkip[];
  coverage: Coverage;
  scopeExclusions: ScopeExclusion[];
  unsupportedFiles: UnsupportedFile[];
}
export function scan(root: string, options?: ScanOptions): Promise<ScanResult>;
