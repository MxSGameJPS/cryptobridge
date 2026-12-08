import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Readable, Writable } from 'node:stream';
import { createReportProtocol } from '../packages/agents/protocol.js';
import { serveReportProtocol } from '../packages/agents/framing.js';
import { prepareMigrationReview } from '../packages/migration/snapshot.js';

const entry = fileURLToPath(new URL('../packages/agents/stdio.js', import.meta.url));
const rpc = (id, method, params) => ({ jsonrpc: '2.0', id, method, ...(params === undefined ? {} : { params }) });
const init = (version = '2025-11-25') => rpc(1, 'initialize', {
  protocolVersion: version, capabilities: {}, clientInfo: { name: 'test', version: '1' }
});
const ready = { jsonrpc: '2.0', method: 'notifications/initialized' };
const lines = messages => messages.map(value => JSON.stringify(value)).join('\n') + '\n';
const call = (id, name, args) => rpc(id, 'tools/call', { name, arguments: args });
const decode = result => JSON.parse(result.result.content[0].text);

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'cb-mcp-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const report = { schemaVersion: '1.1', scannerVersion: '0.1.0', scannerBuild: 'a'.repeat(64),
    policyVersion: '0.6.0', policyBaseVersion: '0.6.0', policySha256: null, findings: [],
    operations: [{ file: 'private-marker.js', line: 1, column: 1, library: 'node:crypto',
      method: 'sign', purpose: 'signature', algorithm: 'Ed25519', confidence: 'static-call', status: 'review' }],
    coverage: { truncated: false }, inventory: { dependencies: [], resolved: [], warnings: [] } };
  const { worklist, snapshot } = prepareMigrationReview(report);
  await writeFile(join(root, 'plan.json'), JSON.stringify({ ...report, worklist, reviewSnapshot: snapshot }));
  return root;
}
function run(root, input, args = ['--workspace', root, '--report', 'review-1=plan.json']) {
  const result = spawnSync(process.execPath, [entry, ...args], { input, encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024 });
  assert.ifError(result.error);
  return { ...result, messages: result.stdout.trim() ? result.stdout.trim().split('\n').map(line => JSON.parse(line)) : [] };
}

test('real stdio process negotiates and exposes exactly two read-only tools', async t => {
  const root = await fixture(t);
  const result = run(root, lines([init(), ready, rpc(2, 'tools/list'), call(3, 'get_capabilities', {}),
    call(4, 'plan_migration', { reportId: 'review-1' }), rpc(5, 'ping')]));
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, '');
  assert.equal(result.messages.length, 5);
  assert.equal(result.messages[0].result.protocolVersion, '2025-11-25');
  assert.deepEqual(result.messages[1].result.tools.map(tool => tool.name), ['get_capabilities', 'plan_migration']);
  assert.ok(result.messages[1].result.tools.every(tool => tool.annotations.readOnlyHint));
  assert.equal(decode(result.messages[2]).sourceScanning, false);
  assert.equal(decode(result.messages[3]).status, 'available');
  assert.equal(decode(result.messages[3]).executionAuthorized, false);
  assert.equal(result.stdout.includes('private-marker'), false);
  assert.deepEqual(result.messages[4].result, {});
});

test('legacy negotiation and lifecycle prevent pre-initialization tool execution', async () => {
  const dispatch = createReportProtocol({ readReviewSummary() { throw new Error('not called'); } });
  assert.equal((await dispatch(rpc(9, 'tools/list'))).error.code, -32000);
  assert.equal((await dispatch(init('2025-06-18'))).result.protocolVersion, '2025-06-18');
  assert.equal((await dispatch(rpc(2, 'tools/list'))).error.code, -32000);
  assert.equal(await dispatch(ready), undefined);
  assert.equal((await dispatch(rpc(3, 'tools/list'))).result.tools.length, 2);
  assert.equal((await dispatch(rpc(4, 'initialize', init().params))).error.code, -32600);
  assert.equal((await dispatch(rpc(3, 'ping'))).error.code, -32600);
  const other = createReportProtocol({});
  assert.equal((await other(init('2026-07-28'))).result.protocolVersion, '2025-11-25');
});

test('unknown tools, arbitrary paths, extra arguments and missing IDs cannot widen access', async t => {
  const root = await fixture(t);
  const result = run(root, lines([init(), ready, call(2, 'scan_project', {}),
    call(3, 'plan_migration', { reportId: '../plan.json' }),
    call(4, 'plan_migration', { reportId: 'review-1', path: root }),
    call(5, 'plan_migration', { reportId: 'unregistered' }), rpc(6, 'resources/read', { uri: root })]));
  assert.equal(result.status, 0);
  assert.deepEqual(result.messages.slice(1, 4).map(m => m.error.code), [-32602, -32602, -32602]);
  assert.equal(result.messages[4].result.isError, true);
  assert.equal(decode(result.messages[4]).status, 'unavailable');
  assert.equal(result.messages[5].error.code, -32601);
  assert.equal(result.stdout.includes(root), false);
});

test('invalid JSON, UTF-8, batches, and notifications are handled without echoing input', async () => {
  const chunks = [Buffer.from('PRIVATE invalid\n'), Buffer.from([0xff, 10]), Buffer.from(lines([[], init(), ready,
    { jsonrpc: '2.0', method: 'notifications/unknown', params: { private: 'PRIVATE' } }, rpc(2, 'ping')]))];
  const output = [];
  const writable = new Writable({ write(chunk, encoding, cb) { output.push(chunk.toString()); cb(); } });
  await serveReportProtocol(Readable.from(chunks), writable, createReportProtocol({}));
  const results = output.map(line => JSON.parse(line));
  assert.deepEqual(results.slice(0, 3).map(m => m.error.code), [-32700, -32700, -32600]);
  assert.equal(results.length, 5);
  assert.equal(output.join('').includes('PRIVATE'), false);
});

test('framing supports fragmented bytes and rejects incomplete, oversized and excessive sessions', async () => {
  const output = [];
  const sink = new Writable({ write(chunk, encoding, cb) { output.push(chunk.toString()); cb(); } });
  const payload = Buffer.from(lines([init(), ready, rpc(2, 'ping')]));
  await serveReportProtocol(Readable.from([payload.subarray(0, 4), payload.subarray(4)]), sink, createReportProtocol({}));
  assert.equal(output.length, 2);
  for (const input of [Buffer.alloc(16385, 65), Buffer.from('{}'), Buffer.from('\n'.repeat(257))]) {
    await assert.rejects(serveReportProtocol(Readable.from([input]), sink, createReportProtocol({})), /limit|Incomplete/);
  }
});

test('startup and transport failures return sanitized stderr and no nonprotocol stdout', async t => {
  const root = await fixture(t);
  const invalid = run(root, '', ['--workspace', root, '--report', 'r=../outside.json']);
  assert.equal(invalid.status, 1);
  assert.equal(invalid.stdout, '');
  assert.equal(invalid.stderr.includes(root), false);
  const oversized = run(root, 'x'.repeat(16385));
  assert.equal(oversized.status, 1);
  assert.equal(oversized.stdout, '');
  assert.equal(oversized.stderr.includes(root), false);
});
