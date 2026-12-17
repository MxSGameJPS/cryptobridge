import test from 'node:test';
import assert from 'node:assert/strict';
import { createReportProtocol } from '../packages/agents/protocol.js';
import { inspectModernParams, modernVersionError, modernResult, modernDiscovery } from '../packages/agents/modern.js';

const prefix = 'io.modelcontextprotocol/';
const params = (version = '2026-07-28', extra = {}) => ({ _meta: {
  [prefix + 'protocolVersion']: version, [prefix + 'clientCapabilities']: {}, ...extra
} });

test('modern envelope requires version and capabilities on every request', () => {
  assert.deepEqual(inspectModernParams(params()), { status: 'valid' });
  assert.deepEqual(inspectModernParams(params('2026-07-28', {
    [prefix + 'clientInfo']: { name: 'client', version: '1' }
  })), { status: 'valid' });
  for (const input of [undefined, null, [], {}, { _meta: [] }, { _meta: {} },
    { _meta: { [prefix + 'protocolVersion']: '2026-07-28' } },
    params('2026-07-28', { [prefix + 'clientCapabilities']: [] }),
    params('2026-07-28', { [prefix + 'clientInfo']: { name: 'client' } }),
    params('2026-07-28', { [prefix + 'clientInfo']: { name: 'x'.repeat(129), version: '1' } }),
    params('PRIVATE'), params('2026-07-28\n')]) {
    assert.deepEqual(inspectModernParams(input), { status: 'invalid' });
  }
});

test('unsupported revision errors list supported versions without reflecting arbitrary input', () => {
  for (const requested of ['2025-11-25', '2030-01-01']) {
    assert.deepEqual(inspectModernParams(params(requested)), { status: 'unsupported', requested });
    const error = modernVersionError(1, requested);
    assert.equal(error.error.code, -32022);
    assert.deepEqual(error.error.data, {
      supported: ['2026-07-28', '2025-11-25', '2025-06-18'], requested
    });
  }
  assert.throws(() => modernVersionError(1, 'PRIVATE'), TypeError);
});

test('modern results stamp server identity and do not preserve caller metadata', () => {
  const result = modernResult(2, { content: [], resultType: 'input_required',
    _meta: { private: 'PRIVATE' } }, '0.1.0');
  assert.deepEqual(result, { jsonrpc: '2.0', id: 2, result: {
    content: [], resultType: 'complete',
    _meta: { [prefix + 'serverInfo']: { name: 'cryptobridge-local', version: '0.1.0' } }
  } });
  assert.throws(() => modernResult(2, null, '0.1.0'), TypeError);
});

test('modern discovery offers only declared revisions and read-only server capabilities without caching', () => {
  const response = modernDiscovery('discover', '0.1.0');
  assert.equal(response.result.resultType, 'complete');
  assert.deepEqual(response.result.supportedVersions, ['2026-07-28', '2025-11-25', '2025-06-18']);
  assert.deepEqual(response.result.capabilities, { tools: { listChanged: false } });
  assert.equal(response.result.ttlMs, 0);
  assert.equal(response.result.cacheScope, 'private');
  assert.equal(Object.hasOwn(response.result, 'serverInfo'), false);
});

const rpc = (id, method, body = {}) => ({ jsonrpc: '2.0', id, method, params: { ...params(), ...body } });
const legacyInit = id => ({ jsonrpc: '2.0', id, method: 'initialize', params: {
  protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'legacy', version: '1' }
} });

test('modern direct tool calls require fresh metadata and preserve report boundaries', async () => {
  const calls = [];
  const dispatch = createReportProtocol({ async readReviewSummary(id, signal) {
    calls.push([id, signal]);
    return { status: 'available', executionAuthorized: false };
  } });
  const listed = await dispatch(rpc(1, 'tools/list'));
  assert.equal(listed.result.resultType, 'complete');
  assert.deepEqual(listed.result.tools.map(tool => tool.name), ['get_capabilities', 'plan_migration', 'compare_reports', 'check_policy']);
  assert.equal(listed.result.ttlMs, 0);
  assert.equal((await dispatch({ jsonrpc: '2.0', id: 2, method: 'tools/list' })).error.code, -32602);
  assert.equal((await dispatch(rpc(3, 'tools/call', { name: 'plan_migration',
    arguments: { reportId: '../private' } }))).error.code, -32602);
  assert.equal((await dispatch(rpc(4, 'tools/call', { name: 'scan_project', arguments: {} }))).error.code, -32602);
  const controller = new AbortController();
  const result = await dispatch(rpc(5, 'tools/call', { name: 'plan_migration',
    arguments: { reportId: 'registered' } }), controller.signal);
  assert.deepEqual(calls, [['registered', controller.signal]]);
  assert.equal(JSON.parse(result.result.content[0].text).executionAuthorized, false);
  assert.equal(result.result._meta[prefix + 'serverInfo'].name, 'cryptobridge-local');
  assert.equal((await dispatch(legacyInit(6))).error.code, -32602);
  assert.equal((await dispatch(rpc(7, 'ping'))).error.code, -32601);
});

test('modern discovery is a probe and valid legacy initialization pins the legacy era', async () => {
  const dispatch = createReportProtocol({});
  assert.equal((await dispatch(rpc(1, 'server/discover'))).result.resultType, 'complete');
  assert.equal((await dispatch(legacyInit(2))).result.protocolVersion, '2025-11-25');
  await dispatch({ jsonrpc: '2.0', method: 'notifications/initialized' });
  assert.equal((await dispatch(rpc(3, 'tools/list'))).error.code, -32600);
  const result = await dispatch({ jsonrpc: '2.0', id: 4, method: 'tools/list' });
  assert.equal(result.result.tools.length, 4);
  assert.equal(Object.hasOwn(result.result, 'resultType'), false);
});

test('unsupported modern revision does not invoke tools or pin the connection', async () => {
  const dispatch = createReportProtocol({ readReviewSummary() { assert.fail('unexpected execution'); } });
  const rejected = await dispatch(rpc(1, 'tools/call', { ...params('2030-01-01'),
    name: 'plan_migration', arguments: { reportId: 'registered' } }));
  assert.equal(rejected.error.code, -32022);
  assert.equal((await dispatch(legacyInit(2))).result.protocolVersion, '2025-11-25');
});
