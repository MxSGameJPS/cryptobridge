import type { Policy, EvidenceStatus } from './index.js';
export function loadPolicy(path: string): Promise<Policy & { baseVersion: string; sha256: string }>;
export function blockedOperations<T extends { confidence: string; status: EvidenceStatus }>(
  operations: readonly T[]
): (T & { confidence: 'static-call'; status: 'blocked' })[];
