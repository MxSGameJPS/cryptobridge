import { createHash } from 'node:crypto';
import { readSource } from '../core/read-source.js';
import { policy } from './index.js';
import { parseParameterRules } from './parameters.js';

const allowed = new Set(['review', 'verify-context', 'blocked']);
const risks = new Set(['high', 'elevated', 'context-dependent', 'unknown']);
const purposes = new Set(['hash', 'mac', 'signature', 'verification', 'signature-digest',
  'verification-digest', 'key-agreement', 'key-generation', 'key-import', 'key-derivation',
  'encryption', 'decryption', 'key-management', 'key-wrap', 'key-unwrap', 'encapsulation', 'decapsulation', 'private-key-operation', 'public-key-operation']);

function record(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function family(name) {
  return typeof name === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name) &&
    !['constructor', 'prototype', '__proto__'].includes(name);
}

function rejectDuplicateProperties(source) {
  const stack = [];
  let previousString;
  for (let i = 0; i < source.length; i++) {
    const token = source[i];
    if (token === '"') {
      const start = i;
      while (++i < source.length && source[i] !== '"') {
        if (source[i] === '\\') i++;
      }
      previousString = source.slice(start, i + 1);
      continue;
    }
    if (token === '{' || token === '[') {
      if (stack.length >= 64) throw new Error('Policy nesting limit exceeded');
      stack.push(token === '{' ? new Set() : null);
    } else if (token === '}' || token === ']') {
      stack.pop();
    } else if (token === ':') {
      const names = stack.at(-1);
      if (!names || previousString === undefined) throw new Error('Invalid policy property');
      const name = JSON.parse(previousString);
      if (names.has(name)) throw new Error('Duplicate policy property');
      names.add(name);
    } else if (token === ' ' || token === '\n' || token === '\r' || token === '\t') {
      continue;
    }
    previousString = undefined;
  }
}

export async function loadPolicy(path) {
  return parsePolicySource(await readSource(path, 64 * 1024));
}

export function parsePolicySource(source) {
  if (typeof source !== 'string' || Buffer.byteLength(source, 'utf8') > 64 * 1024) {
    throw new Error('Invalid policy source');
  }
  const input = JSON.parse(source);
  rejectDuplicateProperties(source);
  if (!input || Array.isArray(input) || typeof input !== 'object' ||
      !Object.keys(input).every(key => ['version', 'statuses', 'risks', 'rules', 'families', 'parameterRules'].includes(key)) ||
      typeof input.version !== 'string' || !/^[a-zA-Z0-9._-]{1,64}$/.test(input.version) ||
      !input.statuses || Array.isArray(input.statuses) || typeof input.statuses !== 'object') {
    throw new Error('Invalid policy document');
  }
  if (Object.keys(input.statuses).length > 256 ||
      (input.families !== undefined && (!Array.isArray(input.families) || input.families.length > 128)) ||
      (input.risks !== undefined && (!record(input.risks) || Object.keys(input.risks).length > 256)) ||
      (input.rules !== undefined && (!Array.isArray(input.rules) || input.rules.length > 256))) {
    throw new Error('Invalid policy limits or fields');
  }
  const declared = new Set();
  for (const algorithm of input.families ?? []) {
    if (!family(algorithm) || Object.hasOwn(policy.statuses, algorithm) || declared.has(algorithm) ||
        !Object.hasOwn(input.statuses, algorithm)) throw new Error('Invalid custom family declaration');
    declared.add(algorithm);
  }
  for (const [algorithm, status] of Object.entries(input.statuses)) {
    if (!family(algorithm) || (!Object.hasOwn(policy.statuses, algorithm) && !declared.has(algorithm)) ||
        !allowed.has(status)) throw new Error('Unknown algorithm family or invalid policy status');
  }
  const statuses = Object.freeze({ ...policy.statuses, ...input.statuses });
  for (const [algorithm, risk] of Object.entries(input.risks ?? {})) {
    if (!family(algorithm) || !Object.hasOwn(statuses, algorithm) || !risks.has(risk)) {
      throw new Error('Invalid policy risk');
    }
  }

  const rules = new Map(policy.rules
    .filter(rule => !Object.hasOwn(input.statuses, rule.algorithm))
    .map(rule => [JSON.stringify([rule.algorithm, rule.purpose]), rule]));
  const seen = new Set();
  for (const rule of input.rules ?? []) {
    if (!record(rule) || Object.keys(rule).length !== 3 ||
        !family(rule.algorithm) || !Object.hasOwn(statuses, rule.algorithm) ||
        !purposes.has(rule.purpose) || !allowed.has(rule.status)) {
      throw new Error('Invalid contextual policy rule');
    }
    const key = JSON.stringify([rule.algorithm, rule.purpose]);
    if (seen.has(key)) throw new Error('Duplicate contextual policy rule');
    seen.add(key);
    rules.set(key, Object.freeze({ algorithm: rule.algorithm, purpose: rule.purpose, status: rule.status }));
  }
  return Object.freeze({
    version: input.version,
    baseVersion: policy.version,
    sha256: createHash('sha256').update(source).digest('hex'),
    statuses,
    risks: Object.freeze({ ...policy.risks, ...input.risks }),
    rules: Object.freeze([...rules.values()]),
    ...(Object.hasOwn(input, 'parameterRules') ? { parameterRules: parseParameterRules(input.parameterRules) } : {})
  });
}

export function blockedOperations(operations) {
  return operations.filter(item => item.confidence === 'static-call' && item.status === 'blocked');
}
