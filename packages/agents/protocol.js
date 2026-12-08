import manifest from '../../package.json' with { type: 'json' };

import { hasModernEnvelope, inspectModernParams, modernVersion, modernVersionError, modernDiscovery, modernResult } from './modern.js';

const versions = ['2025-11-25', '2025-06-18'];
const reportId = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const tools = [
  { name: 'get_capabilities', description: 'Describe this limited local evidence server.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } },
  { name: 'plan_migration', description: 'Read a minimized migration summary for an operator-registered report ID. No changes are authorized.',
    inputSchema: { type: 'object', properties: { reportId: { type: 'string', pattern: reportId.source } },
      required: ['reportId'], additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } },
  { name: 'compare_reports', description: 'Compare two distinct operator-registered reports using minimized counts and provenance. No changes are authorized.',
    inputSchema: { type: 'object', properties: {
      beforeId: { type: 'string', pattern: reportId.source }, afterId: { type: 'string', pattern: reportId.source }
    }, required: ['beforeId', 'afterId'], additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } },
  { name: 'check_policy', description: 'Re-evaluate registered report evidence with the startup-selected Guardian policy. No source verdict or changes are authorized.',
    inputSchema: { type: 'object', properties: { reportId: { type: 'string', pattern: reportId.source } },
      required: ['reportId'], additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } },
  { name: 'scan_project', description: 'Analyze a registered source project and return bounded aggregate counts and coverage. No policy verdict or changes are authorized.',
    inputSchema: { type: 'object', properties: { projectId: { type: 'string', pattern: reportId.source } },
      required: ['projectId'], additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } },
  { name: 'export_cbom', description: 'Export a bounded CycloneDX JSON inventory for an explicitly authorized registered report. Algorithm details may be sensitive.',
    inputSchema: { type: 'object', properties: { reportId: { type: 'string', pattern: reportId.source } },
      required: ['reportId'], additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } }
];

const errors = new Map([
  [-32700, 'Parse error'], [-32600, 'Invalid request'], [-32601, 'Method not found'],
  [-32602, 'Invalid params'], [-32603, 'Internal error'], [-32000, 'Server not initialized']
]);

function object(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function allowedKeys(value, keys) {
  return object(value) && Object.keys(value).every(key => keys.includes(key));
}

function validId(id) {
  return Number.isSafeInteger(id) || typeof id === 'string' && id.length > 0 &&
    id.length <= 128 && !/[\x00-\x1f\x7f]/.test(id);
}

export function requestIdentity(message) {
  if (!object(message) || message.jsonrpc !== '2.0' || typeof message.method !== 'string' ||
      !allowedKeys(message, ['jsonrpc', 'id', 'method', 'params']) ||
      !Object.hasOwn(message, 'id') || !validId(message.id)) return undefined;
  return message.id;
}

export function isReportRequest(message) {
  return message?.method === 'tools/call' &&
    ['plan_migration', 'compare_reports', 'check_policy', 'export_cbom', 'scan_project'].includes(message.params?.name);
}

export function rpcError(id, code) {
  return { jsonrpc: '2.0', id, error: { code, message: errors.get(code) } };
}

function success(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function textResult(id, value, isError = false) {
  return success(id, { content: [{ type: 'text', text: JSON.stringify(value) }], isError });
}

function initParams(params) {
  return object(params) && typeof params.protocolVersion === 'string' &&
    params.protocolVersion.length <= 32 && object(params.capabilities) &&
    object(params.clientInfo) && typeof params.clientInfo.name === 'string' &&
    typeof params.clientInfo.version === 'string';
}

function noArgs(params) {
  return params === undefined || allowedKeys(params, ['_meta']);
}

export function createReportProtocol(executor) {
  const reportAccessEnabled = executor.reportAccessEnabled !== false;
  const cbomExportEnabled = reportAccessEnabled && executor.cbomExportEnabled === true;
  const projectScanEnabled = executor.projectScanEnabled === true;
  const availableTools = tools.filter(tool => (tool.name !== 'export_cbom' || cbomExportEnabled) &&
    (tool.name !== 'scan_project' || projectScanEnabled) &&
    (reportAccessEnabled || !['plan_migration', 'compare_reports', 'check_policy'].includes(tool.name)));
  let state = 'new';
  let era;
  const ids = new Set();
  return async function dispatch(message, signal) {
    if (!object(message) || message.jsonrpc !== '2.0' || typeof message.method !== 'string' ||
        !allowedKeys(message, ['jsonrpc', 'id', 'method', 'params'])) return rpcError(null, -32600);
    const request = Object.hasOwn(message, 'id');
    if (request && !validId(message.id)) return rpcError(null, -32600);
    const { id, method, params } = message;
    if (!request) {
      if (method === 'notifications/initialized' && state === 'initializing' && noArgs(params)) state = 'ready';
      return undefined;
    }
    if (ids.has(id) || ids.size >= 256) return rpcError(id, -32600);
    ids.add(id);
    if (signal?.aborted && isReportRequest(message)) return undefined;
    const modernEnvelope = hasModernEnvelope(params);
    if (era === 'modern' || modernEnvelope || method === 'server/discover') {
      if (era === 'legacy') return rpcError(id, -32600);
      const envelope = inspectModernParams(params);
      if (envelope.status === 'invalid') return rpcError(id, -32602);
      if (envelope.status === 'unsupported') return modernVersionError(id, envelope.requested);
      if (method === 'server/discover') {
        return noArgs(params) ? modernDiscovery(id, manifest.version) : rpcError(id, -32602);
      }
      if (method === 'initialize' || method === 'ping') return rpcError(id, -32601);
      era = 'modern';
      const response = await dispatchTool(id, method, params, signal, true);
      return response?.result ? modernResult(id, response.result, manifest.version) : response;
    }
    if (method === 'ping') return noArgs(params) ? success(id, {}) : rpcError(id, -32602);
    if (method === 'initialize') {
      if (state !== 'new') return rpcError(id, -32600);
      if (!initParams(params)) return rpcError(id, -32602);
      era = 'legacy';
      state = 'initializing';
      return success(id, {
        protocolVersion: versions.includes(params.protocolVersion) ? params.protocolVersion : versions[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'cryptobridge-local', version: manifest.version }
      });
    }
    if (state !== 'ready') return rpcError(id, -32000);
    return dispatchTool(id, method, params, signal, false);
  };

  async function dispatchTool(id, method, params, signal, modern) {
    if (method === 'tools/list') return noArgs(params)
      ? success(id, modern ? { tools: availableTools, ttlMs: 0, cacheScope: 'private' } : { tools: availableTools })
      : rpcError(id, -32602);
    if (method !== 'tools/call') return rpcError(id, -32601);
    if (!allowedKeys(params, ['name', 'arguments', '_meta']) || typeof params.name !== 'string') return rpcError(id, -32602);
    const args = params.arguments === undefined ? {} : params.arguments;
    if (params.name === 'get_capabilities') {
      if (!allowedKeys(args, [])) return rpcError(id, -32602);
      return textResult(id, { transport: 'stdio', protocolVersions: modern ? [modernVersion, ...versions] : versions, reportSummaries: reportAccessEnabled, reportComparison: reportAccessEnabled, reportPolicyChecks: reportAccessEnabled, cbomExport: cbomExportEnabled,
        sourceScanning: projectScanEnabled, policyEditing: false, approvalRequired: true, executionAuthorized: false });
    }
    const validReportId = value => typeof value === 'string' && reportId.test(value);
    let execute;
    if (params.name === 'plan_migration' && reportAccessEnabled && allowedKeys(args, ['reportId']) && validReportId(args.reportId)) {
      execute = () => executor.readReviewSummary(args.reportId, signal);
    } else if (params.name === 'check_policy' && reportAccessEnabled && allowedKeys(args, ['reportId']) && validReportId(args.reportId)) {
      execute = () => executor.checkReportPolicy(args.reportId, signal);
    } else if (params.name === 'scan_project' && projectScanEnabled &&
        allowedKeys(args, ['projectId']) && validReportId(args.projectId)) {
      execute = () => executor.scanProject(args.projectId, signal);
    } else if (params.name === 'export_cbom' && cbomExportEnabled &&
        allowedKeys(args, ['reportId']) && validReportId(args.reportId)) {
      execute = () => executor.exportReportCbom(args.reportId, signal);
    } else if (params.name === 'compare_reports' && reportAccessEnabled && allowedKeys(args, ['beforeId', 'afterId']) &&
        validReportId(args.beforeId) && validReportId(args.afterId) && args.beforeId !== args.afterId) {
      execute = () => executor.compareReportSummaries(args.beforeId, args.afterId, signal);
    } else return rpcError(id, -32602);
    try {
      const summary = await execute();
      if (signal?.aborted) return undefined;
      return textResult(id, summary, summary.status !== 'available');
    } catch {
      if (signal?.aborted) return undefined;
      return rpcError(id, -32603);
    }
  }
}
