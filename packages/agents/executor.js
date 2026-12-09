import { captureRegistrationEntries } from './registration.js';
import { Worker } from 'node:worker_threads';
import { performance } from 'node:perf_hooks';
import { registerReportWorkspace, readOperatorPolicy, unavailable } from './workspace.js';

import { validateScanSummary } from './scan-summary.js';
import { validateCbomResponse } from './cbom-response.js';
import { validateComparisonResponse, validatePolicyResponse, validateMigrationResponse } from './report-response.js';
import { registerProjectWorkspace } from './projects.js';
import { verifyDirectory } from '../core/read-source.js';

const scanEntry = new URL('./scan-worker.js', import.meta.url);
const reportLimits = Object.freeze({ maxOldGenerationSizeMb: 32, maxYoungGenerationSizeMb: 8, stackSizeMb: 4 });
const scanLimits = Object.freeze({ maxOldGenerationSizeMb: 128, maxYoungGenerationSizeMb: 16, stackSizeMb: 4 });

const workerEntry = new URL('./worker.js', import.meta.url);
const maxResponseBytes = 4096;
const idPattern = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;

function decode(message) {
  if (typeof message !== 'string' || Buffer.byteLength(message, 'utf8') > maxResponseBytes) return undefined;
  try {
    const result = JSON.parse(message);
    if (result?.schemaVersion !== '1.0' || result.approvalRequired !== true ||
        result.executionAuthorized !== false || !['available', 'unavailable'].includes(result.status)) return undefined;
    if (result.status === 'unavailable' && Object.keys(result).length !== 4) return undefined;
    return result;
  } catch {
    return undefined;
  }
}

export function runReportWorker(entry, data, timeoutMs, signal) {
  const validate = data.operation === 'comparison' ? validateComparisonResponse :
    data.operation === 'policy' ? value => validatePolicyResponse(value, data.activePolicy) :
    data.operation === 'review' ? validateMigrationResponse :
    data.operation === 'cbom' ? validateCbomResponse :
      undefined;
  if (!validate) return Promise.resolve(unavailable());
  return runWorker(entry, data, timeoutMs, signal, reportLimits, validate);
}

function runWorker(entry, data, timeoutMs, signal, resourceLimits, validate) {
  if (signal?.aborted) return Promise.resolve(unavailable());
  const deadline = performance.now() + timeoutMs;
  return new Promise(resolve => {
    let worker;
    try {
      worker = new Worker(entry, {
        workerData: data,
        execArgv: [],
        env: {},
        stdout: true,
        stderr: true,
        resourceLimits
      });
    } catch {
      resolve(unavailable());
      return;
    }
    worker.stdout.resume();
    worker.stderr.resume();
    let result = unavailable();
    let terminating = false;
    let messages = 0;
    const terminate = () => {
      if (terminating) return;
      terminating = true;
      result = unavailable();
      worker.terminate().catch(() => {});
    };
    const timer = setTimeout(terminate, Math.max(0, deadline - performance.now()));
    signal?.addEventListener('abort', terminate, { once: true });
    if (signal?.aborted) terminate();
    worker.on('message', message => {
      if (terminating) return;
      if (++messages !== 1) return terminate();
      try {
        const decoded = decode(message);
        if (!decoded) return terminate();
        if (decoded.status === 'unavailable') return;
        const validated = validate(decoded);
        if (validated.status !== 'available') return terminate();
        result = validated;
      } catch {
        terminate();
      }
    });
    worker.on('messageerror', terminate);
    worker.on('error', terminate);
    worker.once('exit', code => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', terminate);
      resolve(code === 0 && !terminating && messages === 1 &&
        performance.now() <= deadline ? result : unavailable());
    });
  });
}

function captureCbomGrants(source) {
  if (!Array.isArray(source)) throw new TypeError('Invalid CBOM disclosure configuration');
  const count = source.length;
  if (!Number.isSafeInteger(count) || count < 0 || count > 32) {
    throw new TypeError('Invalid CBOM disclosure configuration');
  }
  const grants = new Set();
  for (let index = 0; index < count; index++) {
    if (!Object.hasOwn(source, index)) throw new TypeError('Invalid CBOM disclosure configuration');
    const id = source[index];
    if (typeof id !== 'string' || !idPattern.test(id) || grants.has(id)) {
      throw new TypeError('Invalid CBOM disclosure configuration');
    }
    grants.add(id);
  }
  return grants;
}

export async function createReportExecutor(root, options) {
  if (!options || !Object.keys(options).every(key => ['reports', 'timeoutMs', 'policyPath', 'cbomReportIds', 'projects', 'scanTimeoutMs'].includes(key)) ||
      !Object.hasOwn(options, 'reports')) throw new TypeError('Invalid report executor configuration');
  const timeoutMs = Object.hasOwn(options, 'timeoutMs') ? options.timeoutMs : 5000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30000) {
    throw new TypeError('Expected timeoutMs between 1 and 30000');
  }
  const cbomAllowed = captureCbomGrants(Object.hasOwn(options, 'cbomReportIds') ? options.cbomReportIds : []);
  const projectEntries = captureRegistrationEntries(Object.hasOwn(options, 'projects') ? options.projects : [],
    true, 'Invalid project registration');
  const hasPolicy = Object.hasOwn(options, 'policyPath');
  const policyPath = hasPolicy ? options.policyPath : undefined;
  const scanTimeoutMs = Object.hasOwn(options, 'scanTimeoutMs') ? options.scanTimeoutMs : 15000;
  if (!Number.isSafeInteger(scanTimeoutMs) || scanTimeoutMs < 1 || scanTimeoutMs > 30000) {
    throw new TypeError('Expected scanTimeoutMs between 1 and 30000');
  }
  const { scope, paths } = await registerReportWorkspace(root, { reports: options.reports }, { allowEmpty: true });
  const projects = await registerProjectWorkspace(scope.path, { projects: projectEntries });
  await verifyDirectory(scope, scope.path);
  const reportAccessEnabled = paths.size > 0;
  if (!reportAccessEnabled && (!projects.projectScanEnabled || hasPolicy)) {
    throw new TypeError('Expected an authorized project or report; policy requires a report');
  }
  const activePolicy = hasPolicy ? await readOperatorPolicy(scope, paths, policyPath) : undefined;
  for (const id of cbomAllowed) {
    if (!paths.has(id)) throw new TypeError('Invalid CBOM disclosure configuration');
  }
  let active = false;
  const registered = id => typeof id === 'string' && idPattern.test(id) && paths.has(id);
  async function execute(data, signal, scan = false) {
    if (signal !== undefined && !(signal instanceof AbortSignal)) return unavailable();
    if (active || signal?.aborted) return unavailable();
    active = true;
    try {
      return scan
        ? await runWorker(scanEntry, { workspace: scope, project: data.project }, scanTimeoutMs, signal, scanLimits, validateScanSummary)
        : await runReportWorker(workerEntry, { scope, ...data }, timeoutMs, signal);
    } finally {
      active = false;
    }
  }
  return Object.freeze({
    async readReviewSummary(id, signal) {
      if (!registered(id)) return unavailable();
      return execute({ operation: 'review', path: paths.get(id) }, signal);
    },
    async checkReportPolicy(id, signal) {
      if (!registered(id)) return unavailable();
      return execute({ operation: 'policy', path: paths.get(id), activePolicy }, signal);
    },
    reportAccessEnabled,
    cbomExportEnabled: cbomAllowed.size > 0,
    async exportReportCbom(id, signal) {
      if (!registered(id) || !cbomAllowed.has(id)) return unavailable();
      return execute({ operation: 'cbom', path: paths.get(id) }, signal);
    },
    projectScanEnabled: projects.projectScanEnabled,
    async scanProject(id, signal) {
      const project = projects.registeredScope(id);
      if (!project) return unavailable();
      return execute({ project }, signal, true);
    },
    async compareReportSummaries(beforeId, afterId, signal) {
      if (!registered(beforeId) || !registered(afterId) || beforeId === afterId) return unavailable();
      return execute({ operation: 'comparison', beforePath: paths.get(beforeId),
        afterPath: paths.get(afterId) }, signal);
    }
  });
}
