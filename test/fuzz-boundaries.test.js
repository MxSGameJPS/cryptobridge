import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough, Readable } from 'node:stream';
import { scan } from '../packages/scanner/index.js';
import { inventory } from '../packages/inventory/index.js';
import { parsePolicySource } from '../packages/policy/custom.js';
import { createBridge } from '../packages/bridge/index.js';
import { toCbom } from '../packages/reports/cbom.js';
import { prepareMigrationReview, verifyMigrationReview } from '../packages/migration/snapshot.js';
import { createReportProtocol } from '../packages/agents/protocol.js';
import { serveReportProtocol } from '../packages/agents/framing.js';

const seed = Number(process.env.CRYPTOBRIDGE_FUZZ_SEED ?? 20261215);
const iterations = Number(process.env.CRYPTOBRIDGE_FUZZ_ITERATIONS ?? 200);
assert.ok(Number.isSafeInteger(seed) && seed >= 0, 'Invalid fuzz seed');
assert.ok(Number.isSafeInteger(iterations) && iterations > 0 && iterations <= 100000, 'Invalid fuzz iteration count');

function generator(label) {
  let state = seed >>> 0;
  for (const char of label) state = Math.imul(state ^ char.charCodeAt(0), 16777619) >>> 0;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let value = Math.imul(state ^ (state >>> 15), state | 1);
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
    return (value ^ (value >>> 14)) >>> 0;
  };
  const below = limit => next() % limit;
  return { below, pick: values => values[below(values.length)] };
}

const fragments = ['\0', '\u2028', '\ud800', '"', "'", '`', '${', '\\u{', '/*', '*/', '//', '{', '}', '[', ']', '(', ')',
  ':', ',', ';', '\r', '\n', '\t', '    ', '__proto__', 'constructor', 'null', '-1', '1e999', '../', '</script>', 'é'];

function mutateText(text, random) {
  let result = text;
  for (let count = 1 + random.below(6); count > 0; count--) {
    const start = random.below(result.length + 1);
    const end = Math.min(result.length, start + random.below(12));
    const operation = random.below(4);
    if (operation === 0) result = result.slice(0, start) + result.slice(end);
    else if (operation === 1) result = result.slice(0, start) + random.pick(fragments) + result.slice(start);
    else if (operation === 2) result = result.slice(0, end) + result.slice(start);
    else result = result.slice(0, start) + random.pick(fragments).repeat(1 + random.below(40)) + result.slice(end);
  }
  return result;
}

const hostileValues = [null, undefined, true, -1, NaN, '', '../x', '__proto__', 'x'.repeat(200), [], {}, [null]];
const at = iteration => 'seed=' + seed + ' iteration=' + iteration;

async function temporary(t) {
  const root = await mkdtemp(join(tmpdir(), 'cb-fuzz-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

test('fuzz: Discovery contains malformed source and keeps a valid sibling visible', async t => {
  const root = await temporary(t);
  const random = generator('discovery');
  const base = "import { createHash, createSign } from 'node:crypto';\nconst options = { name: 'sha1' };\n" +
    "createHash(options.name).update(`${value}`);\ncreateSign('RSA-SHA256');\n";
  const extensions = ['js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'vue', 'svelte', 'html', 'astro'];
  const files = Math.min(iterations, 1000);
  for (let i = 0; i < files; i++) {
    const extension = random.pick(extensions);
    const source = ['vue', 'svelte', 'html'].includes(extension) ? '<script>\n' + base + '</script>\n' : base;
    await writeFile(join(root, 'case-' + i + '.' + extension), mutateText(source, random));
  }
  await writeFile(join(root, 'valid.mjs'), "import { createHash } from 'node:crypto';\ncreateHash('sha1');\n");
  const report = await scan(root, { maxDurationMs: 120000 });
  assert.equal(report.coverage.filesRead, files + 1, at('scan'));
  assert.equal(report.coverage.timeLimitReached, false, at('scan'));
  assert.ok(report.operations.some(item => item.file === 'valid.mjs' && item.algorithm === 'SHA-1'), at('scan'));
});

test('fuzz: inventory contains malformed manifests and lockfiles', async t => {
  const root = await temporary(t);
  const random = generator('inventory');
  const seeds = {
    'package.json': '{"name":"fixture","version":"1.0.0","dependencies":{"jose":"^5.0.0"}}',
    'pnpm-lock.yaml': "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      jose:\n        specifier: ^5.0.0\n        version: 5.2.0\n\npackages:\n\n  jose@5.2.0:\n    resolution: {integrity: sha512-x}\n\nsnapshots:\n\n  jose@5.2.0: {}\n",
    'yarn.lock': '# yarn lockfile v1\n\n\njose@^5.0.0:\n  version "5.2.0"\n  resolved "https://registry.yarnpkg.com/jose"\n',
    'bun.lock': '{\n  "lockfileVersion": 1,\n  "workspaces": { "": { "dependencies": { "jose": "^5.0.0" } } },\n  "packages": { "jose": ["jose@5.2.0", "", {}, "sha512-x"] }\n}\n',
    'package-lock.json': '{"name":"fixture","lockfileVersion":3,"packages":{"":{"dependencies":{"jose":"^5.0.0"}},"node_modules/jose":{"version":"5.2.0"}}}'
  };
  for (let i = 0; i < iterations; i++) {
    const changed = random.pick(Object.keys(seeds));
    for (const [name, source] of Object.entries(seeds)) {
      await writeFile(join(root, name), name === changed || random.below(2) ? mutateText(source, random) : source);
    }
    let result;
    await assert.doesNotReject(async () => { result = await inventory(root); }, at(i));
    assert.ok(Array.isArray(result.warnings) && Array.isArray(result.lockfiles), at(i));
  }
});

test('fuzz: Guardian accepts only policies with known statuses', () => {
  const random = generator('policy');
  const base = JSON.stringify({ version: 'fixture-1', statuses: { 'SHA-1': 'blocked', MD5: 'blocked' },
    risks: { 'SHA-1': 'high' }, rules: [{ algorithm: 'SHA-1', purpose: 'signature', status: 'blocked' }] });
  const statuses = new Set(['review', 'verify-context', 'blocked']);
  let accepted = 0;
  let rejected = 0;
  for (let i = 0; i < iterations * 10; i++) {
    let policy;
    try { policy = parsePolicySource(i === 0 ? base : mutateText(base, random)); } catch (error) {
      assert.ok(error instanceof Error, at(i));
      rejected++;
      continue;
    }
    accepted++;
    assert.ok(Object.isFrozen(policy) && Object.isFrozen(policy.statuses), at(i));
    assert.ok(Object.values(policy.statuses).every(value => statuses.has(value)), at(i));
    assert.ok(policy.rules.every(rule => statuses.has(rule.status)), at(i));
  }
  assert.ok(accepted > 0 && rejected > 0);
});

test('fuzz: MCP dispatch never forwards invalid identifiers to the executor', async () => {
  const random = generator('dispatch');
  const valid = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
  const codes = new Set([-32600, -32601, -32602]);
  let forwarded = 0;
  const accept = (...values) => {
    forwarded++;
    for (const id of values.filter(value => value !== undefined)) assert.match(id, valid);
    return { status: 'available' };
  };
  const executor = { readReviewSummary: accept, checkReportPolicy: accept, compareReportSummaries: accept };
  for (let i = 0; i < iterations * 5; i++) {
    const dispatch = createReportProtocol(executor);
    await dispatch({ jsonrpc: '2.0', id: 'init', method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'fuzz', version: '1' } } });
    await dispatch({ jsonrpc: '2.0', method: 'notifications/initialized' });
    const name = random.pick(['plan_migration', 'check_policy', 'compare_reports', 'export_cbom', 'scan_project', '__proto__']);
    const message = { jsonrpc: '2.0', id: i, method: 'tools/call', params: { name,
      arguments: name === 'compare_reports' ? { beforeId: 'review-1', afterId: 'review-2' } : { reportId: 'review-1' } } };
    if (random.below(3)) message.params.arguments[random.pick(['reportId', 'beforeId', 'projectId'])] = random.pick(hostileValues);
    if (!random.below(3)) message[random.pick(['jsonrpc', 'id', 'method', 'params', 'extra'])] = random.pick(hostileValues);
    const response = await dispatch(message);
    if (response?.error) assert.ok(codes.has(response.error.code), at(i));
  }
  assert.ok(forwarded > 0);
});

test('fuzz: MCP framing emits only bounded JSON lines for altered bytes', async () => {
  const random = generator('framing');
  const base = Buffer.from('{"jsonrpc":"2.0","id":1,"method":"ping"}\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n');
  for (let i = 0; i < iterations; i++) {
    const bytes = Buffer.from(base);
    for (let count = 1 + random.below(8); count > 0; count--) bytes[random.below(bytes.length)] = random.below(256);
    const split = random.below(bytes.length);
    const output = new PassThrough();
    const chunks = [];
    output.on('data', chunk => chunks.push(chunk));
    try {
      await serveReportProtocol(Readable.from([bytes.subarray(0, split), bytes.subarray(split)]), output,
        createReportProtocol({}), { idleTimeoutMs: 10000, sessionTimeoutMs: 10000 });
    } catch (error) {
      assert.equal(error.message, 'Incomplete frame', at(i));
    }
    for (const line of Buffer.concat(chunks).toString('utf8').split('\n').filter(Boolean)) {
      assert.ok(Buffer.byteLength(line) < 16 * 1024, at(i));
      assert.equal(JSON.parse(line).jsonrpc, '2.0', at(i));
    }
  }
});

function fixtureReport() {
  return { schemaVersion: '1.1', scannerVersion: '0.1.0', scannerBuild: 'a'.repeat(64), policyVersion: '0.6.1',
    policyBaseVersion: '0.6.1', policySha256: null, findings: [],
    operations: [{ file: 'a.js', line: 1, column: 1, library: 'node:crypto', method: 'sign', purpose: 'signature',
      algorithm: 'Ed25519', confidence: 'static-call', status: 'review' }],
    coverage: { truncated: false }, inventory: { dependencies: [], resolved: [], warnings: [] } };
}

test('fuzz: CBOM export rejects inconsistent evidence or remains serializable', () => {
  const random = generator('cbom');
  let exported = 0;
  for (let i = 0; i < iterations * 5; i++) {
    const report = fixtureReport();
    const target = random.pick([report, report.operations[0], report.coverage]);
    target[random.pick(Object.keys(target))] = random.pick(hostileValues);
    let bom;
    try { bom = toCbom(report, { includeLocations: true, includeCandidateComponents: true }); } catch (error) {
      assert.ok(error instanceof Error, at(i));
      continue;
    }
    exported++;
    assert.equal(JSON.parse(JSON.stringify(bom)).bomFormat, 'CycloneDX', at(i));
  }
  assert.ok(exported > 0);
});

test('fuzz: Migration rejects every serialized evidence, worklist or snapshot alteration', () => {
  const random = generator('migration');
  const report = fixtureReport();
  const { worklist, snapshot } = prepareMigrationReview(report);
  const original = JSON.stringify({ report, worklist, snapshot });
  assert.equal(verifyMigrationReview(report, worklist, snapshot), true);
  let altered = 0;
  for (let i = 0; i < iterations * 5; i++) {
    const copy = JSON.parse(original);
    const target = random.pick([copy.report, copy.report.operations[0], copy.report.coverage, copy.worklist, copy.snapshot]);
    target[random.pick(Object.keys(target))] = random.pick(hostileValues);
    if (JSON.stringify(copy) === original) continue;
    altered++;
    assert.equal(verifyMigrationReview(copy.report, copy.worklist, copy.snapshot), false, at(i));
  }
  assert.ok(altered > 0);
});

test('fuzz: Bridge rejects altered signatures, messages and key material', () => {
  const random = generator('bridge');
  const suites = ['ed25519', 'ecdsa-p256-sha256'];
  const bridge = createBridge({ allowedSuites: suites });
  for (const id of suites) {
    const pair = bridge.generate(id);
    const message = Buffer.from('synthetic fuzz message');
    const signature = Buffer.from(bridge.sign(id, pair.privateKey, message));
    assert.equal(bridge.verify(id, pair.publicKey, message, signature), true);
    for (let i = 0; i < iterations; i++) {
      const alterSignature = random.below(2) === 1;
      const changed = Buffer.from(alterSignature ? signature : message);
      changed[random.below(changed.length)] ^= 1 << random.below(8);
      const value = random.below(4) ? changed : changed.subarray(0, random.below(changed.length));
      let verified = false;
      try {
        verified = alterSignature ? bridge.verify(id, pair.publicKey, message, value) : bridge.verify(id, pair.publicKey, value, signature);
      } catch (error) { assert.ok(error instanceof Error, id + ' ' + at(i)); }
      assert.equal(verified, false, id + ' ' + at(i));
    }
    for (const key of hostileValues) {
      assert.throws(() => bridge.sign(id, key, message), Error, id);
      assert.throws(() => bridge.verify(id, key, message, signature), Error, id);
    }
  }
});
