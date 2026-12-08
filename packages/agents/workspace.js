import { isAbsolute, join, parse, resolve } from 'node:path';
import { openScope, readSource } from '../core/read-source.js';
import { summarizeMigrationReview } from '../migration/summary.js';
import { parsePolicySource } from '../policy/custom.js';

const maxReportBytes = 1024 * 1024;
const idPattern = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const segmentPattern = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$/;
const reserved = /^(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|$)/i;

function reportPath(value) {
  if (typeof value !== 'string' || value.length > 512 || !value.endsWith('.json')) return false;
  const segments = value.split('/');
  return segments.length <= 16 && segments.every(part =>
    segmentPattern.test(part) && !part.endsWith('.') && !reserved.test(part) &&
    !['node_modules', 'coverage'].includes(part.toLowerCase()));
}

export function unavailable() {
  return { schemaVersion: '1.0', status: 'unavailable', approvalRequired: true, executionAuthorized: false };
}

function registrations(options, allowEmpty) {
  if (!options || Object.keys(options).length !== 1 || !Object.hasOwn(options, 'reports') ||
      !Array.isArray(options.reports) || (!allowEmpty && !options.reports.length) || options.reports.length > 32) {
    throw new TypeError('Invalid report workspace configuration');
  }
  const paths = new Map();
  const usedPaths = new Set();
  for (const entry of options.reports) {
    if (!entry || Object.keys(entry).length !== 2 || !Object.hasOwn(entry, 'id') ||
        !Object.hasOwn(entry, 'path') || typeof entry.id !== 'string' || !idPattern.test(entry.id) ||
        !reportPath(entry.path) || paths.has(entry.id) || usedPaths.has(entry.path.toLowerCase())) {
      throw new TypeError('Invalid report workspace registration');
    }
    paths.set(entry.id, entry.path);
    usedPaths.add(entry.path.toLowerCase());
  }
  return paths;
}

export async function registerReportWorkspace(root, options, { allowEmpty = false } = {}) {
  if (typeof root !== 'string' || !isAbsolute(root) || resolve(root) === parse(resolve(root)).root) {
    throw new TypeError('Expected explicit absolute report workspace');
  }
  const paths = registrations(options, allowEmpty);
  let scope;
  try {
    scope = await openScope(root);
    if (scope.path === parse(scope.path).root) throw new Error('Invalid workspace root');
  } catch {
    throw new Error('Report workspace unavailable');
  }
  return { scope, paths };
}

export async function readOperatorPolicy(scope, paths, path) {
  if (!reportPath(path) || [...paths.values()].some(value => value.toLowerCase() === path.toLowerCase())) {
    throw new TypeError('Invalid operator policy registration');
  }
  try {
    return parsePolicySource(await readSource(join(scope.path, ...path.split('/')), 64 * 1024, scope,
      { rejectHardLinks: true }));
  } catch {
    throw new Error('Operator policy unavailable');
  }
}

export async function readRegisteredReport(scope, path) {
  const content = await readSource(join(scope.path, ...path.split('/')), maxReportBytes, scope,
    { rejectHardLinks: true });
  return JSON.parse(content);
}

export async function readRegisteredReview(scope, path) {
  try {
    const report = await readRegisteredReport(scope, path);
    return summarizeMigrationReview(report, report.worklist, report.reviewSnapshot, report.reviewDecision);
  } catch {
    return unavailable();
  }
}

export async function createReportWorkspace(root, options) {
  const { scope, paths } = await registerReportWorkspace(root, options);
  return Object.freeze({
    async readReviewSummary(id) {
      if (typeof id !== 'string' || !idPattern.test(id) || !paths.has(id)) return unavailable();
      return readRegisteredReview(scope, paths.get(id));
    }
  });
}
