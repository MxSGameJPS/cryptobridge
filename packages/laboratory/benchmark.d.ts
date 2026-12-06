import type { NativeSuite } from '../bridge/index.js';
import type { TimingSummary } from './index.js';
export interface BenchmarkOptions {
  iterations?: number; warmup?: number; rounds?: number; messageBytes?: number; suites?: readonly NativeSuite[];
}
export interface BenchmarkSample {
  timings: { generate: number; sign: number; verify: number } | { generate: number; encapsulate: number; decapsulate: number };
  outputBytes: number;
}
export interface BenchmarkRound {
  round: number; order: number; wallMs: number;
  cpuMicros: { user: number; system: number };
  rssBeforeBytes: number; rssAfterBytes: number; samples: BenchmarkSample[];
}
export interface BenchmarkResult {
  id: NativeSuite; purpose: 'signature' | 'kem'; status: 'passed' | 'unavailable-or-error';
  rounds: BenchmarkRound[]; error?: string;
  timingsMs?: Partial<Record<'generate' | 'sign' | 'verify' | 'encapsulate' | 'decapsulate', TimingSummary>>;
  outputBytes?: { min: number; max: number };
}
export interface BenchmarkReport {
  schemaVersion: '1.0'; methodology: string; provider: string;
  environment: { node: string; openssl: string; platform: string; release: string; arch: string; cpu: string; logicalCpus: number; hostMemoryBytes: number };
  config: Required<BenchmarkOptions>; results: BenchmarkResult[]; limitations: string;
}
export function benchmark(options?: BenchmarkOptions): BenchmarkReport;
