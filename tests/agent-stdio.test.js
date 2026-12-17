import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Readable, Writable, PassThrough } from 'node:stream';
import { createReportProtocol } from '../packages/agents/protocol.js';
import { serveReportProtocol } from '../packages/agents/framing.js';
import { prepareMigrationReview } from '../packages/migration/snapshot.js';
import { createHash } from 'node:crypto';
import { recordMigrationDecision } from '../packages/migration/decision.js';
import { summarizeMigrationReview } from '../packages/migration/summary.js';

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
    policyVersion: '0.6.1', policyBaseVersion: '0.6.1', policySha256: null, findings: [],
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

test('real stdio process negotiates and exposes exactly four read-only tools', async t => {
  const root = await fixture(t);
  const result = run(root, lines([init(), ready, rpc(2, 'tools/list'), call(3, 'get_capabilities', {}),
    call(4, 'plan_migration', { reportId: 'review-1' }), rpc(5, 'ping')]));
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, '');
  assert.equal(result.messages.length, 5);
  assert.equal(result.messages[0].result.protocolVersion, '2025-11-25');
  assert.deepEqual(result.messages[1].result.tools.map(tool => tool.name), ['get_capabilities', 'plan_migration', 'compare_reports', 'check_policy']);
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
  assert.equal((await dispatch(rpc(3, 'tools/list'))).result.tools.length, 4);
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

const cancelled = (id, reason = 'cancel') => ({
  jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: id, reason }
});

function captureOutput() {
  const messages = [];
  const output = new Writable({ write(chunk, encoding, cb) { messages.push(JSON.parse(chunk.toString())); cb(); } });
  return { output, messages };
}

test('cancellation reaches active report execution without cancelling initialization', async () => {
  let started;
  const startedPromise = new Promise(resolve => { started = resolve; });
  let observed = false;
  const dispatch = createReportProtocol({ readReviewSummary(id, signal) {
    started();
    return new Promise(resolve => {
      signal.addEventListener('abort', () => {
        observed = true;
        resolve({ status: 'unavailable' });
      }, { once: true });
    });
  } });
  const input = new PassThrough();
  const { output, messages } = captureOutput();
  const serving = serveReportProtocol(input, output, dispatch, { sessionTimeoutMs: 10000 });
  input.write(lines([init(), cancelled(1), ready, call(2, 'plan_migration', { reportId: 'r' })]));
  await startedPromise;
  input.end(lines([cancelled(999), cancelled(2, 'PRIVATE REASON'), rpc(3, 'ping')]));
  await serving;
  assert.equal(observed, true);
  assert.deepEqual(messages.map(m => m.id), [1, 3]);
  assert.equal(JSON.stringify(messages).includes('PRIVATE REASON'), false);
});

test('queued report cancellation suppresses the response and does not run the worker', async () => {
  let calls = 0;
  const dispatch = createReportProtocol({ readReviewSummary() { calls++; } });
  const { output, messages } = captureOutput();
  await serveReportProtocol(Readable.from([Buffer.from(lines([init(), ready,
    call(2, 'plan_migration', { reportId: 'r' }), cancelled(2), rpc(3, 'ping')]))]), output, dispatch);
  assert.equal(calls, 0);
  assert.deepEqual(messages.map(m => m.id), [1, 3]);
});

test('idle deadline is not reset by incomplete input and session deadline aborts active work', async () => {
  const input = new PassThrough();
  const { output } = captureOutput();
  const idle = serveReportProtocol(input, output, createReportProtocol({}), { idleTimeoutMs: 30, sessionTimeoutMs: 5000 });
  input.write('{"jsonrpc":');
  await assert.rejects(idle, /Idle deadline/);
  const ongoing = new PassThrough();
  let aborted = false;
  const dispatch = createReportProtocol({ readReviewSummary(id, signal) {
    return new Promise(resolve => signal.addEventListener('abort', () => {
      aborted = true;
      resolve({ status: 'unavailable' });
    }, { once: true }));
  } });
  const running = serveReportProtocol(ongoing, captureOutput().output, dispatch,
    { idleTimeoutMs: 1000, sessionTimeoutMs: 100 });
  ongoing.write(lines([init(), ready, call(2, 'plan_migration', { reportId: 'r' })]));
  await assert.rejects(running, /Session deadline/);
  assert.equal(aborted, true);
});

test('bounded queue rejects pipelined overload and invalid deadline values', async () => {
  const { output } = captureOutput();
  const input = Readable.from([Buffer.from(lines(Array.from({ length: 20 }, (_, id) => rpc(id, 'ping'))))]);
  await assert.rejects(serveReportProtocol(input, output, createReportProtocol({})), /Queue limit/);
  for (const options of [{ idleTimeoutMs: 0 }, { sessionTimeoutMs: 3600001 }, { idleTimeoutMs: '5' }]) {
    await assert.rejects(serveReportProtocol(Readable.from([]), captureOutput().output, createReportProtocol({}), options), TypeError);
  }
});

test('session deadline interrupts a stalled output write', async () => {
  const input = new PassThrough();
  const output = new Writable({ write() {} });
  const running = serveReportProtocol(input, output, createReportProtocol({}),
    { idleTimeoutMs: 1000, sessionTimeoutMs: 50 });
  input.write(lines([init()]));
  await assert.rejects(running, /Session deadline/);
  assert.equal(output.destroyed, true);
});

test('real stdio modern discovery and registered summaries retain privacy and legacy isolation', async t => {
  const root = await fixture(t);
  const meta = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28',
    'io.modelcontextprotocol/clientCapabilities': {} };
  const modern = (id, method, args = {}) => rpc(id, method, { ...args, _meta: meta });
  const result = run(root, lines([modern(1, 'server/discover'), modern(2, 'tools/list'),
    modern(3, 'tools/call', { name: 'plan_migration', arguments: { reportId: 'review-1' } }),
    rpc(4, 'tools/list'), init( '2025-11-25')]));
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.messages[0].result.resultType, 'complete');
  assert.equal(result.messages[1].result.tools.length, 4);
  assert.equal(decode(result.messages[2]).status, 'available');
  assert.equal(decode(result.messages[2]).executionAuthorized, false);
  assert.equal(result.messages[3].error.code, -32602);
  assert.equal(result.messages[4].error.code, -32600);
  assert.equal(result.stdout.includes('private-marker'), false);
  assert.equal(result.stdout.includes(root), false);
});

const modernMeta = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28',
  'io.modelcontextprotocol/clientCapabilities': {} };
const modernRequest = (id, method, args = {}) => rpc(id, method, { ...args, _meta: modernMeta });
const modernPlan = id => modernRequest(id, 'tools/call', { name: 'plan_migration', arguments: { reportId: 'r' } });

test('modern stdio accepts bare cancellation and suppresses active response', async () => {
  let started;
  const entered = new Promise(resolve => { started = resolve; });
  let aborted = false;
  const dispatch = createReportProtocol({ readReviewSummary(id, signal) {
    started();
    return new Promise(resolve => signal.addEventListener('abort', () => {
      aborted = true;
      resolve({ status: 'unavailable' });
    }, { once: true }));
  } });
  const input = new PassThrough();
  const { output, messages } = captureOutput();
  const serving = serveReportProtocol(input, output, dispatch, { sessionTimeoutMs: 10000 });
  input.write(lines([modernPlan(1)]));
  await entered;
  input.end(lines([cancelled(1, 'PRIVATE REASON'), modernRequest(2, 'tools/list')]));
  await serving;
  assert.equal(aborted, true);
  assert.deepEqual(messages.map(m => m.id), [2]);
  assert.equal(messages[0].result.resultType, 'complete');
  assert.equal(JSON.stringify(messages).includes('PRIVATE REASON'), false);
});

test('modern cancellation rejects malformed envelopes and cancels queued valid requests', async () => {
  let calls = 0;
  const dispatch = createReportProtocol({ async readReviewSummary() {
    calls++;
    return { status: 'available' };
  } });
  const { output, messages } = captureOutput();
  const notice = (id, meta) => ({ ...cancelled(id), params: { requestId: id, _meta: meta } });
  await serveReportProtocol(Readable.from([Buffer.from(lines([
    modernRequest(1, 'tools/list'), modernPlan(2),
    notice(2, { ...modernMeta, 'io.modelcontextprotocol/protocolVersion': '2030-01-01' }),
    notice(2, []), notice(2, { 'io.modelcontextprotocol/clientInfo': {} }),
    modernPlan(3), notice(3, modernMeta), modernRequest(4, 'tools/list')
  ]))]), output, dispatch);
  assert.equal(calls, 1);
  assert.deepEqual(messages.map(m => m.id), [1, 2, 4]);
});

test('explicit modern cancellation cannot cancel a legacy report request', async () => {
  let calls = 0;
  const dispatch = createReportProtocol({ async readReviewSummary() {
    calls++;
    return { status: 'available' };
  } });
  const { output, messages } = captureOutput();
  await serveReportProtocol(Readable.from([Buffer.from(lines([init(), ready,
    call(2, 'plan_migration', { reportId: 'r' }),
    { ...cancelled(2), params: { requestId: 2, _meta: modernMeta } },
    rpc(3, 'ping')]))]), output, dispatch);
  assert.equal(calls, 1);
  assert.deepEqual(messages.map(m => m.id), [1, 2, 3]);
});

test('real stdio compares registered pairs in all three revisions and rejects extra authority', async t => {
  const root = await fixture(t);
  const after = JSON.parse(await readFile(join(root, 'plan.json'), 'utf8'));
  after.operations = [];
  await writeFile(join(root, 'after.json'), JSON.stringify(after));
  const args = ['--workspace', root, '--report', 'review-1=plan.json', '--report', 'after=after.json'];
  for (const version of ['2025-06-18', '2025-11-25', '2026-07-28']) {
    const modern = version === '2026-07-28';
    const invoke = (id, arguments_) => modern
      ? modernRequest(id, 'tools/call', { name: 'compare_reports', arguments: arguments_ })
      : call(id, 'compare_reports', arguments_);
    const start = modern ? [] : [init(version), ready];
    const result = run(root, lines([...start,
      invoke(2, { beforeId: 'review-1', afterId: 'after' }),
      invoke(3, { beforeId: 'review-1', afterId: 'unknown' }),
      invoke(4, { beforeId: '../plan.json', afterId: 'after' }),
      invoke(5, { beforeId: 'review-1', afterId: 'review-1' }),
      invoke(6, { beforeId: 'review-1', afterId: 'after', path: root }),
      invoke(7, { beforeId: 'review-1' })]), args);
    assert.equal(result.status, 0, result.stderr);
    const responses = result.messages.slice(modern ? 0 : 1);
    const summary = decode(responses[0]);
    assert.equal(summary.status, 'available');
    assert.deepEqual(summary.operations, { changedGroups: 1, addedOccurrences: 0, removedOccurrences: 1 });
    assert.equal(summary.projectIdentityVerified, false);
    assert.equal(summary.securityRegressionEstablished, false);
    assert.equal(summary.executionAuthorized, false);
    assert.equal(decode(responses[1]).status, 'unavailable');
    assert.equal(responses[1].result.isError, true);
    assert.deepEqual(responses.slice(2).map(m => m.error.code), [-32602, -32602, -32602, -32602]);
    assert.equal(result.stdout.includes(root), false);
    assert.equal(result.stdout.includes('private-marker'), false);
    assert.equal(result.stdout.includes('Ed25519'), false);
  }
});

test('comparison cancellation aborts an active request and suppresses queued execution', async () => {
  for (const modern of [false, true]) {
    let started;
    const entered = new Promise(resolve => { started = resolve; });
    let calls = 0;
    let aborted = false;
    const dispatch = createReportProtocol({ compareReportSummaries(before, after, signal) {
      calls++;
      started();
      return new Promise(resolve => signal.addEventListener('abort', () => {
        aborted = true;
        resolve({ status: 'unavailable' });
      }, { once: true }));
    } });
    const input = new PassThrough();
    const { output, messages } = captureOutput();
    const serving = serveReportProtocol(input, output, dispatch, { sessionTimeoutMs: 10000 });
    const invoke = id => modern ? modernRequest(id, 'tools/call', {
      name: 'compare_reports', arguments: { beforeId: 'a', afterId: 'b' }
    }) : call(id, 'compare_reports', { beforeId: 'a', afterId: 'b' });
    input.write(lines([...(modern ? [] : [init(), ready]), invoke(2)]));
    await entered;
    input.end(lines([invoke(3), cancelled(3), cancelled(2),
      modern ? modernRequest(4, 'tools/list') : rpc(4, 'ping')]));
    await serving;
    assert.equal(calls, 1);
    assert.equal(aborted, true);
    assert.deepEqual(messages.map(m => m.id), modern ? [4] : [1, 4]);
  }
});

test('stdio operator policy configuration fails closed before exposing tools', async t => {
  const root = await fixture(t);
  await writeFile(join(root, 'policy.json'), JSON.stringify({ version: 'operator', statuses: { Ed25519: 'blocked' } }));
  const args = ['--workspace', root, '--report', 'review-1=plan.json', '--policy', 'policy.json'];
  const valid = run(root, lines([init(), ready, rpc(2, 'tools/list')]), args);
  assert.equal(valid.status, 0, valid.stderr);
  assert.equal(valid.messages[1].result.tools.length, 4);
  for (const invalid of [args.concat('--policy', 'policy.json'),
    [...args.slice(0, -1), '../policy.json'], [...args.slice(0, -1), 'missing.json']]) {
    const result = run(root, lines([init()]), invalid);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.equal(result.stderr.includes(root), false);
  }
});

test('Guardian checks use only startup-selected policies across all three revisions', async t => {
  const root = await fixture(t);
  await writeFile(join(root, 'policy.json'), JSON.stringify({ version: 'operator-1', statuses: { Ed25519: 'blocked' } }));
  const args = ['--workspace', root, '--report', 'review-1=plan.json'];
  for (const version of ['2025-06-18', '2025-11-25', '2026-07-28']) {
    const modern = version === '2026-07-28';
    const invoke = (id, arguments_) => modern
      ? modernRequest(id, 'tools/call', { name: 'check_policy', arguments: arguments_ })
      : call(id, 'check_policy', arguments_);
    const start = modern ? [] : [init(version), ready];
    const input = lines([...start, invoke(2, { reportId: 'review-1' }),
      invoke(3, { reportId: 'unknown' }), invoke(4, { reportId: '../plan.json' }),
      invoke(5, { reportId: 'review-1', policyPath: 'policy.json' }),
      invoke(6, { reportId: 'review-1', policy: { statuses: {} } }),
      invoke(7, {})]);
    for (const custom of [false, true]) {
      const result = run(root, input, custom ? [...args, '--policy', 'policy.json'] : args);
      assert.equal(result.status, 0, result.stderr);
      const responses = result.messages.slice(modern ? 0 : 1);
      const summary = decode(responses[0]);
      assert.equal(summary.status, 'available');
      assert.equal(summary.policySource, custom ? 'operator' : 'built-in');
      assert.equal(summary.outcome, custom ? 'blocked' : 'inconclusive');
      assert.equal(summary.counts.blocked, custom ? 1 : 0);
      assert.equal(summary.executionAuthorized, false);
      assert.equal(summary.sourceRevalidated, false);
      assert.equal(summary.reportAuthenticityVerified, false);
      assert.equal(responses[0].result.isError, false);
      assert.equal(responses[1].result.isError, true);
      assert.equal(decode(responses[1]).status, 'unavailable');
      assert.deepEqual(responses.slice(2).map(m => m.error.code), [-32602, -32602, -32602, -32602]);
      for (const marker of [root, 'private-marker', 'Ed25519', 'policy.json']) assert.equal(result.stdout.includes(marker), false);
    }
  }
});

test('Guardian cancellation shares active and queued report cancellation across both eras', async () => {
  for (const modern of [false, true]) {
    let started;
    const entered = new Promise(resolve => { started = resolve; });
    let calls = 0;
    let aborted = false;
    const dispatch = createReportProtocol({ checkReportPolicy(id, signal) {
      calls++;
      started();
      return new Promise(resolve => signal.addEventListener('abort', () => {
        aborted = true;
        resolve({ status: 'unavailable' });
      }, { once: true }));
    } });
    const input = new PassThrough();
    const { output, messages } = captureOutput();
    const serving = serveReportProtocol(input, output, dispatch, { sessionTimeoutMs: 10000 });
    const invoke = id => modern ? modernRequest(id, 'tools/call', {
      name: 'check_policy', arguments: { reportId: 'r' }
    }) : call(id, 'check_policy', { reportId: 'r' });
    input.write(lines([...(modern ? [] : [init(), ready]), invoke(2)]));
    await entered;
    input.end(lines([invoke(3), cancelled(3), cancelled(2),
      modern ? modernRequest(4, 'tools/list') : rpc(4, 'ping')]));
    await serving;
    assert.equal(calls, 1);
    assert.equal(aborted, true);
    assert.deepEqual(messages.map(m => m.id), modern ? [4] : [1, 4]);
  }
});

test('stdio accepts explicit CBOM grants only for registered IDs before tool exposure', async t => {
  const root = await fixture(t);
  const args = ['--workspace', root, '--report', 'review-1=plan.json'];
  const input = lines([init(), ready, rpc(2, 'tools/list')]);
  const valid = run(root, input, [...args, '--allow-cbom', 'review-1']);
  assert.equal(valid.status, 0, valid.stderr);
  assert.equal(valid.messages[1].result.tools.length, 5);
  for (const flags of [['--allow-cbom'], ['--allow-cbom', 'unknown'],
    ['--allow-cbom', '../plan.json'], ['--allow-cbom', 'review-1', '--allow-cbom', 'review-1']]) {
    const invalid = run(root, input, [...args, ...flags]);
    assert.equal(invalid.status, 1);
    assert.equal(invalid.stdout, '');
    assert.equal(invalid.stderr.includes(root), false);
  }
});

test('CBOM discovery and direct calls honor per-report startup grants across all revisions', async t => {
  const root = await fixture(t);
  await writeFile(join(root, 'after.json'), await readFile(join(root, 'plan.json')));
  const args = ['--workspace', root, '--report', 'review-1=plan.json', '--report', 'after=after.json'];
  for (const version of ['2025-06-18', '2025-11-25', '2026-07-28']) {
    const modern = version === '2026-07-28';
    const invoke = (id, name, arguments_) => modern
      ? modernRequest(id, 'tools/call', { name, arguments: arguments_ })
      : call(id, name, arguments_);
    const list = modern ? modernRequest(2, 'tools/list') : rpc(2, 'tools/list');
    const start = modern ? [] : [init(version), ready];
    const input = lines([...start, list, invoke(3, 'get_capabilities', {}),
      invoke(4, 'export_cbom', { reportId: 'review-1' }),
      invoke(5, 'export_cbom', { reportId: 'after' }),
      invoke(6, 'export_cbom', { reportId: 'unknown' }),
      invoke(7, 'export_cbom', { reportId: '../plan.json' }),
      invoke(8, 'export_cbom', { reportId: 'review-1', includeLocations: true }),
      invoke(9, 'export_cbom', { reportId: 'review-1', format: 'xml' })]);
    for (const enabled of [false, true]) {
      const result = run(root, input, enabled ? [...args, '--allow-cbom', 'review-1'] : args);
      assert.equal(result.status, 0, result.stderr);
      const responses = result.messages.slice(modern ? 0 : 1);
      const names = responses[0].result.tools.map(tool => tool.name);
      assert.equal(names.length, enabled ? 5 : 4);
      assert.equal(names.includes('export_cbom'), enabled);
      assert.equal(decode(responses[1]).cbomExport, enabled);
      if (enabled) {
        const value = decode(responses[2]);
        assert.equal(value.status, 'available');
        assert.equal(value.cbom.bomFormat, 'CycloneDX');
        assert.equal(value.cbom.specVersion, '1.6');
        assert.equal(value.cbom.components[0].name, 'Ed25519');
        assert.equal(value.reportAuthenticityVerified, false);
        assert.equal(value.sourceRevalidated, false);
        assert.equal(value.executionAuthorized, false);
        assert.equal(responses[2].result.isError, false);
        assert.equal(Object.hasOwn(value.cbom.components[0], 'evidence'), false);
        assert.equal(JSON.stringify(value).includes('a'.repeat(64)), false);
        assert.deepEqual(decode(responses[3]), decode(responses[4]));
        assert.equal(decode(responses[3]).status, 'unavailable');
        assert.equal(responses[3].result.isError, true);
        assert.equal(responses[4].result.isError, true);
        assert.deepEqual(responses.slice(5).map(m => m.error.code), [-32602, -32602, -32602]);
      } else {
        assert.deepEqual(responses.slice(2).map(m => m.error.code), Array(6).fill(-32602));
        assert.equal(result.stdout.includes('Ed25519'), false);
      }
      assert.equal(result.stdout.includes('private-marker'), false);
      assert.equal(result.stdout.includes(root), false);
    }
  }
});

test('authorized CBOM requests support shared active and queued cancellation', async () => {
  for (const modern of [false, true]) {
    let started;
    const entered = new Promise(resolve => { started = resolve; });
    let calls = 0;
    let aborted = false;
    const dispatch = createReportProtocol({ cbomExportEnabled: true, exportReportCbom(id, signal) {
      calls++;
      started();
      return new Promise(resolve => signal.addEventListener('abort', () => {
        aborted = true;
        resolve({ status: 'unavailable' });
      }, { once: true }));
    } });
    const input = new PassThrough();
    const { output, messages } = captureOutput();
    const serving = serveReportProtocol(input, output, dispatch, { sessionTimeoutMs: 10000 });
    const invoke = id => modern ? modernRequest(id, 'tools/call', {
      name: 'export_cbom', arguments: { reportId: 'r' }
    }) : call(id, 'export_cbom', { reportId: 'r' });
    input.write(lines([...(modern ? [] : [init(), ready]), invoke(2)]));
    await entered;
    input.end(lines([invoke(3), cancelled(3), cancelled(2),
      modern ? modernRequest(4, 'tools/list') : rpc(4, 'ping')]));
    await serving;
    assert.equal(calls, 1);
    assert.equal(aborted, true);
    assert.deepEqual(messages.map(m => m.id), modern ? [4] : [1, 4]);
  }
});


test('source scanning is conditionally exposed in all protocol revisions with ID-only arguments', async t => {
  const root = await fixture(t);
  await mkdir(join(root, 'project'));
  await writeFile(join(root, 'project', 'source-private-marker.ts'),
    "import { createHash } from 'node:crypto'; createHash('sha256');");
  const args = ['--workspace', root, '--report', 'review-1=plan.json'];
  for (const version of ['2025-06-18', '2025-11-25', '2026-07-28']) {
    const modern = version === '2026-07-28';
    const invoke = (id, name, arguments_) => modern
      ? modernRequest(id, 'tools/call', { name, arguments: arguments_ })
      : call(id, name, arguments_);
    const list = modern ? modernRequest(2, 'tools/list') : rpc(2, 'tools/list');
    const input = lines([...(modern ? [] : [init(version), ready]), list,
      invoke(3, 'get_capabilities', {}), invoke(4, 'scan_project', { projectId: 'p' }),
      invoke(5, 'scan_project', { projectId: 'unknown' }),
      invoke(6, 'scan_project', { projectId: 'review-1' }),
      invoke(7, 'scan_project', { projectId: '../project' }),
      invoke(8, 'scan_project', { projectId: 'p', path: root }),
      invoke(9, 'scan_project', { projectId: 'p', timeoutMs: 30000 }),
      invoke(10, 'scan_project', { reportId: 'review-1' })]);
    for (const enabled of [false, true]) {
      const result = run(root, input, enabled ? [...args, '--project', 'p=project'] : args);
      assert.equal(result.status, 0, result.stderr);
      const responses = result.messages.slice(modern ? 0 : 1);
      assert.equal(responses[0].result.tools.length, enabled ? 5 : 4);
      assert.equal(responses[0].result.tools.some(tool => tool.name === 'scan_project'), enabled);
      assert.equal(decode(responses[1]).sourceScanning, enabled);
      if (enabled) {
        const summary = decode(responses[2]);
        assert.equal(summary.status, 'available');
        assert.equal(summary.outcome, 'inconclusive');
        assert.equal(summary.counts.staticOperations, 1);
        assert.equal(summary.executionAuthorized, false);
        assert.equal(summary.policyEvaluated, false);
        assert.equal(responses[2].result.isError, false);
        assert.equal(responses[3].result.isError, true);
        assert.equal(responses[4].result.isError, true);
        assert.deepEqual(decode(responses[3]), decode(responses[4]));
        assert.equal(decode(responses[3]).status, 'unavailable');
        assert.deepEqual(responses.slice(5).map(m => m.error.code), Array(4).fill(-32602));
      } else {
        assert.deepEqual(responses.slice(2).map(m => m.error.code), Array(7).fill(-32602));
      }
      for (const marker of [root, 'source-private-marker', 'SHA-256']) {
        assert.equal(result.stdout.includes(marker), false);
      }
    }
  }
});

test('invalid project startup grants fail closed before any tool is advertised', async t => {
  const root = await fixture(t);
  await mkdir(join(root, 'project'));
  const args = ['--workspace', root, '--report', 'review-1=plan.json'];
  for (const flags of [['--project'], ['--project', 'p=../project'],
    ['--project', 'p=missing'], ['--project', 'p=project', '--project', 'q=project'],
    ['--project', 'p=project', '--scan-timeout-ms', '30001'],
    ['--scan-timeout-ms', '1', '--scan-timeout-ms', '2']]) {
    const result = run(root, lines([init()]), [...args, ...flags]);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.equal(result.stderr.includes(root), false);
  }
});

test('source requests support active and queued cancellation in both protocol eras', async () => {
  for (const modern of [false, true]) {
    let started;
    const entered = new Promise(resolve => { started = resolve; });
    let calls = 0;
    let aborted = false;
    const dispatch = createReportProtocol({ projectScanEnabled: true, scanProject(id, signal) {
      calls++;
      started();
      return new Promise(resolve => signal.addEventListener('abort', () => {
        aborted = true;
        resolve({ status: 'unavailable' });
      }, { once: true }));
    } });
    const input = new PassThrough();
    const { output, messages } = captureOutput();
    const serving = serveReportProtocol(input, output, dispatch, { sessionTimeoutMs: 10000 });
    const invoke = id => modern ? modernRequest(id, 'tools/call', {
      name: 'scan_project', arguments: { projectId: 'p' }
    }) : call(id, 'scan_project', { projectId: 'p' });
    input.write(lines([...(modern ? [] : [init(), ready]), invoke(2)]));
    await entered;
    input.end(lines([invoke(3), cancelled(3), cancelled(2),
      modern ? modernRequest(4, 'tools/list') : rpc(4, 'ping')]));
    await serving;
    assert.equal(calls, 1);
    assert.equal(aborted, true);
    assert.deepEqual(messages.map(m => m.id), modern ? [4] : [1, 4]);
  }
});


test('source-only stdio advertises only capabilities and scanning in every revision', async t => {
  const root = await fixture(t);
  await mkdir(join(root, 'project'));
  await writeFile(join(root, 'project', 'source.ts'),
    "import { createHash } from 'node:crypto'; createHash('sha256');");
  const args = ['--workspace', root, '--project', 'p=project'];
  for (const version of ['2025-06-18', '2025-11-25', '2026-07-28']) {
    const modern = version === '2026-07-28';
    const invoke = (id, name, arguments_) => modern
      ? modernRequest(id, 'tools/call', { name, arguments: arguments_ })
      : call(id, name, arguments_);
    const list = modern ? modernRequest(2, 'tools/list') : rpc(2, 'tools/list');
    const result = run(root, lines([...(modern ? [] : [init(version), ready]), list,
      invoke(3, 'get_capabilities', {}), invoke(4, 'scan_project', { projectId: 'p' }),
      invoke(5, 'plan_migration', { reportId: 'review-1' }),
      invoke(6, 'compare_reports', { beforeId: 'review-1', afterId: 'other' }),
      invoke(7, 'check_policy', { reportId: 'review-1' }),
      invoke(8, 'export_cbom', { reportId: 'review-1' })]), args);
    assert.equal(result.status, 0, result.stderr);
    const responses = result.messages.slice(modern ? 0 : 1);
    assert.deepEqual(responses[0].result.tools.map(tool => tool.name), ['get_capabilities', 'scan_project']);
    const caps = decode(responses[1]);
    for (const key of ['reportSummaries', 'reportComparison', 'reportPolicyChecks', 'cbomExport']) {
      assert.equal(caps[key], false);
    }
    assert.equal(caps.sourceScanning, true);
    assert.equal(decode(responses[2]).status, 'available');
    assert.deepEqual(responses.slice(3).map(message => message.error.code), Array(4).fill(-32602));
  }
  for (const flags of [[], ['--allow-cbom', 'review-1'], ['--policy', 'plan.json']]) {
    const invalid = run(root, lines([init()]), ['--workspace', root, ...flags]);
    assert.equal(invalid.status, 1);
    assert.equal(invalid.stdout, '');
  }
  for (const flags of [['--allow-cbom', 'review-1'], ['--policy', 'plan.json']]) {
    const invalid = run(root, lines([init()]), [...args, ...flags]);
    assert.equal(invalid.status, 1);
    assert.equal(invalid.stdout, '');
  }
});

test('closed output stops an idle session without waiting for the session deadline', async () => {
  const input = new PassThrough();
  const { output } = captureOutput();
  const serving = serveReportProtocol(input, output, createReportProtocol({}),
    { idleTimeoutMs: 10000, sessionTimeoutMs: 15000 });
  const rejected = assert.rejects(serving, /Output closed/);
  output.destroy();
  await rejected;
  assert.equal(input.destroyed, true);
  assert.equal(output.listenerCount('close'), 0);
});

test('closed output cancels active report work and discards queued work', async () => {
  const input = new PassThrough();
  const { output, messages } = captureOutput();
  let start;
  const started = new Promise(resolve => { start = resolve; });
  let calls = 0;
  let aborted = false;
  const dispatch = createReportProtocol({ readReviewSummary(id, signal) {
    calls++;
    return new Promise(resolve => {
      signal.addEventListener('abort', () => {
        aborted = true;
        resolve({ status: 'unavailable' });
      }, { once: true });
      start();
    });
  } });
  const serving = serveReportProtocol(input, output, dispatch,
    { idleTimeoutMs: 10000, sessionTimeoutMs: 15000 });
  const rejected = assert.rejects(serving, /Output closed/);
  input.write(lines([init(), ready, call(2, 'plan_migration', { reportId: 'r' }),
    call(3, 'plan_migration', { reportId: 'r' })]));
  await started;
  output.destroy();
  await rejected;
  assert.equal(aborted, true);
  assert.equal(calls, 1);
  assert.deepEqual(messages.map(m => m.id), [1]);
  assert.equal(input.destroyed, true);
});

test('closed output interrupts a pending write and rejects a preclosed stream', async () => {
  const input = new PassThrough();
  let start;
  const started = new Promise(resolve => { start = resolve; });
  const output = new Writable({ write() { start(); } });
  const serving = serveReportProtocol(input, output, createReportProtocol({}),
    { idleTimeoutMs: 10000, sessionTimeoutMs: 15000 });
  const rejected = assert.rejects(serving, /Output closed/);
  input.write(lines([init()]));
  await started;
  output.destroy();
  await rejected;
  assert.equal(input.destroyed, true);
  const closed = new PassThrough();
  closed.destroy();
  await assert.rejects(serveReportProtocol(Readable.from([]), closed, createReportProtocol({})), /Output closed/);
});

test('cancellation cannot suppress duplicate ID errors or target a duplicate request', async () => {
  for (const version of ['2025-06-18', '2025-11-25', '2026-07-28']) {
    const modern = version === '2026-07-28';
    const invoke = id => modern
      ? modernRequest(id, 'tools/call', { name: 'plan_migration', arguments: { reportId: 'r' } })
      : call(id, 'plan_migration', { reportId: 'r' });
    const list = id => modern ? modernRequest(id, 'tools/list') : rpc(id, 'tools/list');
    const setup = modern ? [] : [init(version), ready];
    let calls = 0;
    const dispatch = createReportProtocol({ readReviewSummary() {
      calls++;
      return { status: 'available' };
    } });
    const { output, messages } = captureOutput();
    await serveReportProtocol(Readable.from([Buffer.from(lines([
      ...setup, list(10), invoke(10), cancelled(10),
      invoke(11), invoke(11), cancelled(11),
      invoke(12), list(13)
    ]))]), output, dispatch);
    const duplicates = messages.filter(message => message.error?.code === -32600);
    assert.deepEqual(duplicates.map(message => message.id), [10, 11]);
    assert.equal(calls, 1);
    assert.equal(messages.some(message => message.id === 12 && message.result), true);
    assert.equal(messages.some(message => message.id === 13 && message.result), true);
  }
});

test('request identity remains type-sensitive and malformed envelopes do not reserve cancellation authority', async () => {
  const { output, messages } = captureOutput();
  let calls = 0;
  const dispatch = createReportProtocol({ readReviewSummary() {
    calls++;
    return { status: 'available' };
  } });
  await serveReportProtocol(Readable.from([Buffer.from(lines([
    init(), ready, { ...call(7, 'plan_migration', { reportId: 'r' }), unexpected: true },
    call(7, 'plan_migration', { reportId: 'r' }), cancelled(7),
    call('7', 'plan_migration', { reportId: 'r' }), rpc(8, 'ping')
  ]))]), output, dispatch);
  assert.equal(calls, 1);
  assert.equal(messages.some(message => message.id === 7), false);
  assert.equal(messages.some(message => message.id === '7' && message.result), true);
  assert.equal(messages.some(message => message.id === null && message.error?.code === -32600), true);
});

test('finished output stops a session even when automatic stream destruction is disabled', async () => {
  const input = new PassThrough();
  const output = new Writable({ autoDestroy: false, write(chunk, encoding, cb) { cb(); } });
  const serving = serveReportProtocol(input, output, createReportProtocol({}),
    { idleTimeoutMs: 10000, sessionTimeoutMs: 15000 });
  const rejected = assert.rejects(serving, /Output closed/);
  output.end();
  await rejected;
  assert.equal(output.destroyed, false);
  assert.equal(input.destroyed, true);
  assert.equal(output.listenerCount('finish'), 0);
});

test('queued cancellation preserves argument and disabled-tool errors in every revision', async () => {
  for (const version of ['2025-06-18', '2025-11-25', '2026-07-28']) {
    const modern = version === '2026-07-28';
    const invoke = (id, name, args) => modern
      ? modernRequest(id, 'tools/call', { name, arguments: args })
      : call(id, name, args);
    let calls = 0;
    const dispatch = createReportProtocol({ readReviewSummary() {
      calls++;
      return { status: 'available' };
    } });
    const { output, messages } = captureOutput();
    await serveReportProtocol(Readable.from([Buffer.from(lines([
      ...(modern ? [modernRequest(1, 'tools/list')] : [init(version), ready]),
      invoke(2, 'plan_migration', { reportId: '../private' }), cancelled(2),
      invoke(3, 'export_cbom', { reportId: 'r' }), cancelled(3),
      invoke(4, 'compare_reports', { beforeId: 'r', afterId: 'r' }), cancelled(4),
      invoke(5, 'plan_migration', { reportId: 'r', extra: true }), cancelled(5),
      invoke(6, 'plan_migration', { reportId: 'r' }), cancelled(6),
      invoke(7, 'plan_migration', { reportId: 'r' })
    ]))]), output, dispatch);
    assert.deepEqual(messages.map(m => m.id), [1, 2, 3, 4, 5, 7]);
    assert.deepEqual(messages.slice(1, 5).map(m => m.error?.code), Array(4).fill(-32602));
    assert.equal(calls, 1);
    assert.equal(messages[5].result.isError, false);
  }
});

test('cancellation does not bypass initialization or modern version validation', async () => {
  const { output, messages } = captureOutput();
  let calls = 0;
  const dispatch = createReportProtocol({ readReviewSummary() {
    calls++;
    return { status: 'available' };
  } });
  const unsupported = modernRequest(3, 'tools/call', {
    name: 'plan_migration', arguments: { reportId: 'r' }
  });
  unsupported.params._meta = { ...unsupported.params._meta,
    'io.modelcontextprotocol/protocolVersion': '2030-01-01' };
  await serveReportProtocol(Readable.from([Buffer.from(lines([
    rpc(1, 'ping'),
    call(2, 'plan_migration', { reportId: 'r' }), cancelled(2),
    unsupported, cancelled(3),
    modernRequest(4, 'tools/call', { name: 'plan_migration', arguments: { reportId: 'r' } }), cancelled(4),
    call(5, 'plan_migration', { reportId: 'r' }), cancelled(5)
  ]))]), output, dispatch);
  assert.deepEqual(messages.map(m => m.id), [1, 2, 3, 5]);
  assert.deepEqual(messages.slice(1).map(m => m.error?.code), [-32000, -32022, -32602]);
  assert.equal(calls, 0);
});

test('bytewise framing preserves multibyte text and accepts the exact frame limit', async () => {
  const id = 'ação-雪';
  const message = Buffer.from(JSON.stringify(rpc(id, 'ping')));
  const padded = Buffer.concat([message, Buffer.alloc(16 * 1024 - message.length, 32)]);
  async function* fragments() {
    for (let i = 0; i < padded.length; i++) yield padded.subarray(i, i + 1);
    yield Buffer.from('\n' + lines([rpc(2, 'ping'), rpc(3, 'ping')]));
  }
  const { output, messages } = captureOutput();
  await serveReportProtocol(Readable.from(fragments()), output, createReportProtocol({}));
  assert.deepEqual(messages, [id, 2, 3].map(id => ({ jsonrpc: '2.0', id, result: {} })));
});

test('fragmented frame limits reject overflow and incomplete tails without reusing stale bytes', async () => {
  const full = Buffer.alloc(16 * 1024, 32);
  for (const [tail, error] of [[Buffer.alloc(48 * 1024 + 1, 120), /Frame limit/], [Buffer.alloc(0), /Incomplete frame/]]) {
    const { output, messages } = captureOutput();
    const chunks = [Buffer.from(lines([rpc(1, 'ping')])), full.subarray(0, 8192),
      full.subarray(8192), tail];
    await assert.rejects(serveReportProtocol(Readable.from(chunks), output, createReportProtocol({})), error);
    assert.ok(messages.every(message => message.id === 1));
  }
  const { output, messages } = captureOutput();
  await serveReportProtocol(Readable.from([Buffer.from(lines([rpc('longer-identifier', 'ping')]) +
    '\n' + lines([rpc(2, 'ping')]))]), output, createReportProtocol({}));
  assert.deepEqual(messages.map(message => message.id), ['longer-identifier', null, 2]);
  assert.equal(messages[1].error.code, -32700);
});

test('real stdio preserves migration decision status and privacy across all protocol revisions', async t => {
  const root = await fixture(t);
  const { worklist, reviewSnapshot: snapshot, ...report } = JSON.parse(await readFile(join(root, 'plan.json'), 'utf8'));
  const artifacts = ['test-evidence', 'rollback-plan', 'compatibility-review', 'key-lifecycle-review']
    .map((kind, index) => ({ kind, id: 'private-artifact-' + index, sha256: String(index + 1).repeat(64) }));
  const current = recordMigrationDecision(report, worklist, snapshot, {
    reviewerId: 'private-reviewer', reviewedAt: '2026-01-01T00:00:00.000Z',
    decision: 'recommend-review', artifacts
  });
  const { recordSha256: oldDigest, ...oldPayload } = current;
  assert.equal(typeof oldDigest, 'string');
  oldPayload.artifacts = oldPayload.artifacts.filter(item => item.kind !== 'key-lifecycle-review');
  const legacy = { ...oldPayload, recordSha256: createHash('sha256')
    .update('cryptobridge-migration-decision-v1').update('\0').update(JSON.stringify(oldPayload)).digest('hex') };
  const changed = structuredClone(report);
  changed.operations[0].line = 2;
  const next = prepareMigrationReview(changed);
  const missingInventory = { ...report, inventory: {} };
  const missing = prepareMigrationReview(missingInventory);
  const rootLockfile = { ...report, lockfilePackages: [{ name: 'private-lockfile-package', version: '1.2.3', file: 'yarn.lock' }] };
  const rootPlan = prepareMigrationReview(rootLockfile);
  const partialLockfile = { ...report, inventory: { ...report.inventory,
    lockfiles: [{ file: 'private.lock', status: 'partial' }] } };
  const partialPlan = prepareMigrationReview(partialLockfile);
  const cases = [
    ['current', report, worklist, snapshot, current, 'current'],
    ['legacy', report, worklist, snapshot, legacy, 'invalid'],
    ['forged', report, worklist, snapshot, { ...current, executionAuthorized: true }, 'invalid'],
    ['stale', changed, next.worklist, next.snapshot, current, 'stale'],
    ['absent', report, worklist, snapshot, undefined, 'not-provided'],
    ['missing-inventory', missingInventory, missing.worklist, missing.snapshot, undefined, 'not-provided'],
    ['root-lockfile', rootLockfile, rootPlan.worklist, rootPlan.snapshot, current, 'stale'],
    ['partial-lockfile', partialLockfile, partialPlan.worklist, partialPlan.snapshot, current, 'stale']
  ];
  const args = ['--workspace', root];
  for (const [id, evidence, list, bound, record] of cases) {
    const document = { ...evidence, worklist: list, reviewSnapshot: bound,
      ...(record === undefined ? {} : { reviewDecision: record }) };
    await writeFile(join(root, id + '.json'), JSON.stringify(document));
    args.push('--report', id + '=' + id + '.json');
  }
  for (const version of ['2025-06-18', '2025-11-25', '2026-07-28']) {
    const modern = version === '2026-07-28';
    const invoke = (id, reportId) => modern
      ? modernRequest(id, 'tools/call', { name: 'plan_migration', arguments: { reportId } })
      : call(id, 'plan_migration', { reportId });
    const requests = cases.map(([id], index) => invoke(index + 2, id));
    const result = run(root, lines([...(modern ? [] : [init(version), ready]), ...requests]), args);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, '');
    const responses = result.messages.slice(modern ? 0 : 1);
    assert.equal(responses.length, cases.length);
    for (const [index, [id, evidence, list, bound, record, status]] of cases.entries()) {
      const response = responses[index];
      assert.equal(response.id, index + 2);
      assert.notEqual(response.result.isError, true);
      assert.ok(Buffer.byteLength(response.result.content[0].text, 'utf8') <= 4096);
      const summary = decode(response);
      assert.deepEqual(summary, summarizeMigrationReview(evidence, list, bound, record));
      assert.equal(summary.status, 'available');
      const lockfileInvestigation = ['root-lockfile', 'partial-lockfile'].includes(id);
      assert.equal(summary.reviewState, id === 'missing-inventory' || lockfileInvestigation ? 'investigation-required' : 'review-required');
      assert.equal(summary.reasons.includes('lockfile-path-review-required'), lockfileInvestigation);
      assert.equal(summary.reasons.includes('missing-dependency-inventory'), id === 'missing-inventory');
      assert.equal(summary.decisionStatus, status);
      assert.equal(summary.approvalRequired, true);
      assert.equal(summary.executionAuthorized, false);
    }
    for (const privateValue of [root, 'private-marker.js', 'private-lockfile-package', 'private.lock', 'yarn.lock', 'private-reviewer', '2026-01-01T00:00:00.000Z',
      report.scannerBuild, current.recordSha256, legacy.recordSha256, snapshot.evidenceSha256,
      snapshot.worklistSha256, next.snapshot.evidenceSha256, ...artifacts.flatMap(item => [item.id, item.sha256])]) {
      assert.equal(result.stdout.includes(privateValue), false, privateValue);
    }
  }
});


test('N-11 recovers one complete oversized frame without parsing or dispatching its contents', async () => {
  const oversized = Buffer.from(JSON.stringify(call('private-id', 'plan_migration', {reportId:'private-marker'}))
    + ' '.repeat(20 * 1024) + '\n');
  const calls = [];
  const dispatch = async value => { calls.push(value); return {jsonrpc:'2.0',id:value.id,result:{}}; };
  const valid = Buffer.from(lines([rpc(2,'ping')]));
  for (const chunks of [[Buffer.concat([oversized,valid])],
    [oversized.subarray(0,16384),oversized.subarray(16384,oversized.length-1),
      Buffer.concat([oversized.subarray(oversized.length-1),valid])]]) {
    calls.length = 0;
    const {output,messages} = captureOutput();
    await serveReportProtocol(Readable.from(chunks),output,dispatch);
    assert.deepEqual(calls,[rpc(2,'ping')]);
    assert.deepEqual(messages.map(value=>value.id),[null,2]);
    assert.equal(messages[0].error.code,-32700);
    assert.doesNotMatch(JSON.stringify(messages),/private-id|private-marker/);
  }
});

test('N-11 preserves fail-closed limits for repeated, incomplete and excessive oversized input', async () => {
  const frame = Buffer.concat([Buffer.alloc(64 * 1024,32),Buffer.from('\n')]);
  const {output,messages} = captureOutput();
  await serveReportProtocol(Readable.from([frame]),output,createReportProtocol({}));
  assert.equal(messages[0].error.code,-32700);
  assert.equal(messages.length,1);
  for (const [chunks,error] of [
    [[frame,frame],/Frame limit/],
    [[Buffer.alloc(64 * 1024 + 1,32),Buffer.from('\n')],/Frame limit/],
    [[Buffer.alloc(20 * 1024,32)],/Incomplete frame/]
  ]) {
    const {output,messages} = captureOutput();
    let dispatched = 0;
    await assert.rejects(serveReportProtocol(Readable.from(chunks),output,async()=>{dispatched++;}),error);
    assert.equal(dispatched,0);
    assert.ok(messages.every(message=>message.id===null && message.error.code===-32700));
  }
});

test('N-11 real stdio recovers a single oversized line and retains negotiated state', async t => {
  const root = await fixture(t);
  const result = run(root,lines([init(),ready]) + 'x'.repeat(20 * 1024) + '\n' + lines([rpc(2,'ping'),rpc(3,'tools/list')]));
  assert.equal(result.status,0,result.stderr);
  assert.equal(result.stderr,'');
  assert.deepEqual(result.messages.map(message=>message.id),[1,null,2,3]);
  assert.equal(result.messages[1].error.code,-32700);
  assert.deepEqual(result.messages[2].result,{});
  assert.equal(result.messages[3].result.tools.length,4);
});
