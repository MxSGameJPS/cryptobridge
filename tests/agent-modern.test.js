import test from 'node:test';
import assert from 'node:assert/strict';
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
