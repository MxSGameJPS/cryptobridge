import { createHash } from 'node:crypto';
import { readSource } from '../core/read-source.js';
import { policy } from './index.js';

const allowed = new Set(['review', 'verify-context', 'blocked']);

export async function loadPolicy(path) {
  const source = await readSource(path, 64 * 1024);
  const input = JSON.parse(source);
  if (!input || Array.isArray(input) || typeof input !== 'object' ||
      !Object.keys(input).every(key => ['version', 'statuses'].includes(key)) ||
      typeof input.version !== 'string' || !/^[a-zA-Z0-9._-]{1,64}$/.test(input.version) ||
      !input.statuses || Array.isArray(input.statuses) || typeof input.statuses !== 'object') {
    throw new Error('Invalid policy document');
  }
  for (const [algorithm, status] of Object.entries(input.statuses)) {
    if (!Object.hasOwn(policy.statuses, algorithm) || !allowed.has(status)) {
      throw new Error('Unknown algorithm family or invalid policy status');
    }
  }
  return {
    version: input.version,
    baseVersion: policy.version,
    sha256: createHash('sha256').update(source).digest('hex'),
    statuses: Object.freeze({ ...policy.statuses, ...input.statuses })
  };
}

export function blockedOperations(operations) {
  return operations.filter(item => item.confidence === 'static-call' && item.status === 'blocked');
}
