import type { NativeSuite } from '../bridge/index.js';
export interface TimingSummary {
  count: number; min: number; median: number; p95: number; max: number; mean: number;
}
export interface LabResult {
  id: NativeSuite; purpose: 'signature' | 'kem';
  status: 'passed' | 'failed' | 'unavailable-or-error';
  negativeChecks?: { attempted: number; passed: number };
  keygenMs?: number; meanRoundTripMs?: number;
  timingsMs?: Partial<Record<'sign' | 'verify' | 'encapsulate' | 'decapsulate', TimingSummary>>;
  outputBytes?: { min: number; max: number };
  errorCode?: string;
}
export interface LaboratoryReport {
  runtime: string; openssl: string; platform: string; arch: string; cpu: string;
  iterations: number; warmupIterations: number; messageBytes: number; results: LabResult[]; note: string;
}
export function summarize(samples: readonly number[]): TimingSummary;
export function laboratory(iterations?: number): LaboratoryReport;
