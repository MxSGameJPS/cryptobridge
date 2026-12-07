export interface SourceLocation { file: string; line: number; column: number }
export interface Finding extends SourceLocation { algorithm: string; confidence: 'lexical' }
export interface Operation extends SourceLocation {
  algorithm: string | null;
  possibleAlgorithms?: string[];
  possibleAlgorithmsIncomplete?: boolean;
  confidence: 'static-call';
  library: string;
  method: string;
  purpose: string;
  algorithmRole?: 'allowlist';
  valueSources?: string[];
  wrapperTrace?: SourceLocation[];
}
export interface Coverage {
  filesRead: number; filesParsed: number; entriesVisited: number;
  excludedDirectories: number; symbolicLinks: number; truncated: boolean; sourceBytes: number;
}
export interface ScanResult {
  findings: Finding[];
  operations: Operation[];
  skipped: string[];
  lexicalSkipped: { file: string; reason: string }[];
  semanticSkipped: { file: string; reason: string }[];
  coverage: Coverage;
}
export function scan(root: string): Promise<ScanResult>;
