import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import fc from 'fast-check';
import { scan } from '../../packages/scanner/index.js';
import { parsePolicySource } from '../../packages/policy/custom.js';
import { toCbom } from '../../packages/reports/cbom.js';
import { createReportProtocol } from '../../packages/agents/protocol.js';

const seed = Number(process.env.CRYPTOBRIDGE_PROPERTY_SEED ?? '20261217');
assert.ok(Number.isInteger(seed) && seed >= -2147483648 && seed <= 2147483647);
const replay = process.env.CRYPTOBRIDGE_PROPERTY_PATH;
const selected = process.env.CRYPTOBRIDGE_PROPERTY_NAME;
const names = ['discovery', 'guardian', 'cbom', 'mcp'];
assert.ok(selected === undefined || names.includes(selected));
assert.ok(replay === undefined || selected !== undefined);
function property(name, runs, assertion) {
  test(name, { skip: selected !== undefined && selected !== name }, async () => {
    await fc.assert(assertion, { seed, numRuns: runs, ...(replay === undefined ? {} : { path: replay }) });
  });
}

property('discovery', 24, fc.asyncProperty(
  fc.array(fc.constantFrom('/*', '*/', '"', "'", '\0', '{', '}', '\n', 'createHash(', '???'), { minLength: 1, maxLength: 32 }),
  fc.constantFrom('sha1', 'sha256', 'sha512'), async (fragments, algorithm) => {
    const root = await mkdtemp(join(tmpdir(), 'cb-property-'));
    try {
      await writeFile(join(root, 'broken.js'), fragments.join(''));
      await writeFile(join(root, 'valid.mjs'), "import { createHash } from 'node:crypto';\ncreateHash('" + algorithm + "');\n");
      const report = await scan(root, { maxDurationMs: 10000 });
      assert.equal(report.coverage.filesRead, 2);
      assert.equal(report.coverage.timeLimitReached, false);
      const expected = { sha1: 'SHA-1', sha256: 'SHA-256', sha512: 'SHA-512' }[algorithm];
      assert.ok(report.operations.some(op => op.file === 'valid.mjs' && op.algorithm === expected));
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  }
));

const statuses = ['review', 'verify-context', 'blocked'];
property('guardian', 100, fc.property(
  fc.constantFrom(...statuses), fc.jsonValue(), (valid, invalid) => {
    const source = JSON.stringify({ version: 'property-1', statuses: { 'SHA-1': valid } });
    const policy = parsePolicySource(source);
    assert.equal(policy.statuses['SHA-1'], valid);
    assert.ok(Object.isFrozen(policy) && Object.isFrozen(policy.statuses));
    if (!statuses.includes(invalid)) {
      assert.throws(() => parsePolicySource(JSON.stringify({ version: 'property-1', statuses: { 'SHA-1': invalid } })));
    }
    assert.throws(() => parsePolicySource('{"version":"property-1","statuses":{"SHA-1":"review","SHA-1":"blocked"}}'));
  }
));

property('cbom', 100, fc.property(
  fc.array(fc.constantFrom('SHA-1', 'SHA-256', 'SHA-512', 'MD5'), { minLength: 1, maxLength: 32 }),
  fc.integer({ min: 1, max: 9999 }), (algorithms, line) => {
    const report = { schemaVersion: '1.1', operations: algorithms.map(algorithm => ({
      file: 'src/property-secret.js', line, algorithm, purpose: 'hash', confidence: 'static-call'
    })) };
    const plain = toCbom(report);
    assert.deepEqual(toCbom(report), plain);
    assert.equal(plain.bomFormat, 'CycloneDX');
    assert.equal(plain.components.length, new Set(algorithms).size);
    assert.equal(new Set(plain.components.map(item => item['bom-ref'])).size, plain.components.length);
    assert.ok(!JSON.stringify(plain).includes('property-secret.js'));
    const located = toCbom(report, { includeLocations: true });
    for (const item of located.components) {
      assert.deepEqual(item.evidence.occurrences, [{ location: 'src/property-secret.js', line }]);
    }
    assert.deepEqual(JSON.parse(JSON.stringify(plain)), plain);
  }
));

property('mcp', 100, fc.asyncProperty(
  fc.string({ maxLength: 80 }), fc.integer({ min: 0, max: 999999 }), async (suffix, number) => {
    const calls = [];
    const dispatch = createReportProtocol({
      readReviewSummary: id => { calls.push(id); return { status: 'available' }; }
    });
    const initialized = await dispatch({ jsonrpc: '2.0', id: 0, method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'property', version: '1' } } });
    assert.ok(initialized.result);
    await dispatch({ jsonrpc: '2.0', method: 'notifications/initialized' });
    const request = (id, reportId) => ({ jsonrpc: '2.0', id, method: 'tools/call',
      params: { name: 'plan_migration', arguments: { reportId } } });
    const rejected = await dispatch(request(1, '../' + suffix));
    assert.equal(rejected.error.code, -32602);
    assert.deepEqual(calls, []);
    const valid = 'review-' + number;
    const accepted = await dispatch(request(2, valid));
    assert.equal(accepted.result.isError, false);
    assert.deepEqual(calls, [valid]);
  }
));
