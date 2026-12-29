import { createHash } from 'node:crypto';
import { readSource, decodeDocument } from '../core/read-source.js';
import { policy } from './index.js';
import { parseParameterRules } from './parameters.js';

const allowed = new Set(['review', 'verify-context', 'blocked']);
const risks = new Set(['high', 'elevated', 'context-dependent', 'unknown']);
const purposes = new Set(['hash', 'mac', 'signature', 'verification', 'signature-digest',
  'verification-digest', 'key-agreement', 'key-generation', 'key-import', 'key-export', 'key-derivation',
  'password-hashing', 'password-verification', 'salt-generation',
  'encryption', 'decryption', 'key-management', 'key-wrap', 'key-unwrap', 'encapsulation', 'decapsulation', 'private-key-operation', 'public-key-operation']);

// EN: diagnostic is printed by the CLI; never put file values, parser messages or paths in it.
// ES: La CLI imprime diagnostic; no incluir valores, mensajes del analizador ni rutas.
// PT: A CLI imprime diagnostic; não incluir valores, mensagens do parser nem caminhos.
class PolicyInputError extends Error {
  constructor(message, diagnostic) {
    super(message);
    this.diagnostic = diagnostic;
  }
}

function record(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function family(name) {
  return typeof name === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name) &&
    !['constructor', 'prototype', '__proto__'].includes(name);
}

function unknownFamily(name, declared) {
  if (!family(name)) {
    return 'Unknown algorithm family in "statuses" (name not shown because it is not a valid identifier).';
  }
  const simplify = value => value.toLowerCase().replace(/[^a-z0-9]/g, '');
  const similar = [...Object.keys(policy.statuses), ...declared].filter(known => simplify(known) === simplify(name));
  return 'Unknown algorithm family "' + name + '" in "statuses".' + (similar.length === 1
    ? ' Did you mean "' + similar[0] + '"?' : ' Declare custom names in "families".');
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
      if (stack.length >= 64) {
        throw new PolicyInputError('Policy nesting limit exceeded', 'The policy JSON exceeds the nesting limit.');
      }
      stack.push(token === '{' ? new Set() : null);
    } else if (token === '}' || token === ']') {
      stack.pop();
    } else if (token === ':') {
      const names = stack.at(-1);
      if (!names || previousString === undefined) {
        throw new PolicyInputError('Invalid policy property', 'The policy JSON contains an invalid property.');
      }
      const name = JSON.parse(previousString);
      if (names.has(name)) {
        throw new PolicyInputError('Duplicate policy property', 'Duplicate property name in the policy JSON.');
      }
      names.add(name);
    } else if (token === ' ' || token === '\n' || token === '\r' || token === '\t') {
      continue;
    }
    previousString = undefined;
  }
}

export async function loadPolicy(path) {
  return parsePolicySource(await readSource(path, 64 * 1024, undefined, { decode: decodeDocument }));
}

export function parsePolicySource(source) {
  if (typeof source !== 'string' || Buffer.byteLength(source, 'utf8') > 64 * 1024) {
    throw new PolicyInputError('Invalid policy source', 'The policy text exceeds the 64 KiB limit.');
  }
  let input;
  try {
    input = JSON.parse(source);
  } catch (error) {
    // EN: Keep the SyntaxError type for existing callers.
    // ES: Conservar el tipo SyntaxError para los llamadores existentes.
    // PT: Manter o tipo SyntaxError para os chamadores existentes.
    error.diagnostic = 'The policy file is not valid JSON.';
    throw error;
  }
  rejectDuplicateProperties(source);
  if (!input || Array.isArray(input) || typeof input !== 'object' ||
      !Object.keys(input).every(key => ['version', 'statuses', 'risks', 'rules', 'families', 'parameterRules'].includes(key)) ||
      typeof input.version !== 'string' || !/^[a-zA-Z0-9._-]{1,64}$/.test(input.version) ||
      !input.statuses || Array.isArray(input.statuses) || typeof input.statuses !== 'object') {
    throw new PolicyInputError('Invalid policy document', 'Invalid policy document: expected an object with ' +
      'a "version" string, a "statuses" object and only the fields version, statuses, risks, rules, ' +
      'families and parameterRules.');
  }
  if (Object.keys(input.statuses).length > 256 ||
      (input.families !== undefined && (!Array.isArray(input.families) || input.families.length > 128)) ||
      (input.risks !== undefined && (!record(input.risks) || Object.keys(input.risks).length > 256)) ||
      (input.rules !== undefined && (!Array.isArray(input.rules) || input.rules.length > 256))) {
    throw new PolicyInputError('Invalid policy limits or fields', 'A policy field has the wrong type or ' +
      'exceeds its limit: statuses 256, families 128, risks 256, rules 256.');
  }
  const declared = new Set();
  for (const algorithm of input.families ?? []) {
    if (!family(algorithm) || Object.hasOwn(policy.statuses, algorithm) || declared.has(algorithm) ||
        !Object.hasOwn(input.statuses, algorithm)) {
      throw new PolicyInputError('Invalid custom family declaration', 'Invalid "families" entry: each one must ' +
        'be a new, unique algorithm name that also appears in "statuses".');
    }
    declared.add(algorithm);
  }
  for (const [algorithm, status] of Object.entries(input.statuses)) {
    if (!family(algorithm) || (!Object.hasOwn(policy.statuses, algorithm) && !declared.has(algorithm))) {
      throw new PolicyInputError('Unknown algorithm family or invalid policy status',
        unknownFamily(algorithm, declared));
    }
    if (!allowed.has(status)) {
      throw new PolicyInputError('Unknown algorithm family or invalid policy status', 'Invalid status for ' +
        'algorithm family "' + algorithm + '". Use one of: ' + [...allowed].join(', ') + '.');
    }
  }
  const statuses = Object.freeze({ ...policy.statuses, ...input.statuses });
  for (const [algorithm, risk] of Object.entries(input.risks ?? {})) {
    if (!family(algorithm) || !Object.hasOwn(statuses, algorithm) || !risks.has(risk)) {
      throw new PolicyInputError('Invalid policy risk', 'Invalid "risks" entry: use a known algorithm family ' +
        'and one of: ' + [...risks].join(', ') + '.');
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
      throw new PolicyInputError('Invalid contextual policy rule', 'Invalid "rules" entry: each rule needs ' +
        'exactly "algorithm", "purpose" and "status" with supported values.');
    }
    const key = JSON.stringify([rule.algorithm, rule.purpose]);
    if (seen.has(key)) {
      throw new PolicyInputError('Duplicate contextual policy rule',
        'Duplicate rule in "rules" for the same algorithm and purpose.');
    }
    seen.add(key);
    rules.set(key, Object.freeze({ algorithm: rule.algorithm, purpose: rule.purpose, status: rule.status }));
  }
  let parameterRules;
  if (Object.hasOwn(input, 'parameterRules')) {
    try {
      parameterRules = parseParameterRules(input.parameterRules);
    } catch (error) {
      throw new PolicyInputError(error.message, 'Invalid "parameterRules": use at most 4 unique, ' +
        'supported RSA or DSA parameter rules.');
    }
  }
  return Object.freeze({
    version: input.version,
    baseVersion: policy.version,
    sha256: createHash('sha256').update(source).digest('hex'),
    statuses,
    risks: Object.freeze({ ...policy.risks, ...input.risks }),
    rules: Object.freeze([...rules.values()]),
    ...(parameterRules ? { parameterRules } : {})
  });
}

export function blockedOperations(operations) {
  return operations.filter(item => item.confidence === 'static-call' && item.status === 'blocked');
}
