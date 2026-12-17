import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rename, rm, link } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { prepareMigrationReview } from '../packages/migration/snapshot.js';
import { createReportExecutor, runReportWorker } from '../packages/agents/executor.js';

const unavailable = { schemaVersion: '1.0', status: 'unavailable', approvalRequired: true, executionAuthorized: false };

function plan() {
  const report = { schemaVersion: '1.1', scannerVersion: '0.1.0', scannerBuild: 'a'.repeat(64),
    policyVersion: '0.6.1', policyBaseVersion: '0.6.1', policySha256: null, findings: [],
    operations: [{ file: 'private-source.js', line: 1, column: 1, library: 'node:crypto',
      method: 'sign', purpose: 'signature', algorithm: 'Ed25519', confidence: 'static-call', status: 'review' }],
    coverage: { truncated: false }, inventory: { dependencies: [], resolved: [], warnings: [] } };
  const { worklist, snapshot } = prepareMigrationReview(report);
  return JSON.stringify({ ...report, worklist, reviewSnapshot: snapshot });
}

async function fixture(t) {
  const parent = await mkdtemp(join(tmpdir(), 'cb-executor-'));
  t.after(() => rm(parent, { recursive: true, force: true }));
  const root = join(parent, 'authorized');
  await mkdir(root);
  await writeFile(join(root, 'plan.json'), plan());
  return { parent, root };
}
const options = () => ({ reports: [{ id: 'review-1', path: 'plan.json' }], timeoutMs: 10000 });

test('fixed worker reads registered reports and returns only minimized data', async t => {
  const { root } = await fixture(t);
  const executor = await createReportExecutor(root, options());
  const result = await executor.readReviewSummary('review-1');
  assert.equal(result.status, 'available');
  assert.equal(result.operations.groups, 1);
  assert.equal(result.executionAuthorized, false);
  assert.equal(JSON.stringify(result).includes('private-source.js'), false);
  assert.equal(Object.isFrozen(executor), true);
  assert.deepEqual(Object.keys(executor), ['readReviewSummary', 'checkReportPolicy', 'reportAccessEnabled', 'cbomExportEnabled', 'exportReportCbom', 'projectScanEnabled', 'scanProject', 'compareReportSummaries']);
  assert.deepEqual(await executor.readReviewSummary('../plan.json'), unavailable);
});

test('executor rejects overlapping requests without a queue and recovers after exit', async t => {
  const { root } = await fixture(t);
  const executor = await createReportExecutor(root, options());
  const first = executor.readReviewSummary('review-1');
  const second = executor.readReviewSummary('review-1');
  assert.deepEqual(await second, unavailable);
  assert.equal((await first).status, 'available');
  assert.equal((await executor.readReviewSummary('review-1')).status, 'available');
});

test('worker receives the original root identity rather than reopening authority', async t => {
  const { parent, root } = await fixture(t);
  const executor = await createReportExecutor(root, options());
  await rename(root, join(parent, 'old'));
  await mkdir(root);
  await writeFile(join(root, 'plan.json'), plan());
  assert.deepEqual(await executor.readReviewSummary('review-1'), unavailable);
});

test('executor validates operator configuration and rejects unregistered worker options', async t => {
  const { root } = await fixture(t);
  for (const timeoutMs of [0, 30001, NaN, '100', 1.5, null]) {
    await assert.rejects(createReportExecutor(root, { ...options(), timeoutMs }), TypeError);
  }
  await assert.rejects(createReportExecutor(root, { ...options(), worker: './arbitrary.js' }), TypeError);
  await assert.rejects(createReportExecutor(root, { ...options(), reports: [{ id: 'r', path: '../plan.json' }] }), TypeError);
});

test('nonterminating worker is stopped at its deadline', { timeout: 15000 }, async () => {
  const entry = new URL('../reference/agents/stalled-worker.js', import.meta.url);
  assert.deepEqual(await runReportWorker(entry, { operation: 'review' }, 100), unavailable);
});

test('worker exceptions and oversized responses are reduced to fixed unavailable metadata', async () => {
  for (const name of ['failed-worker.js', 'oversized-worker.js']) {
    const entry = new URL('../reference/agents/' + name, import.meta.url);
    assert.deepEqual(await runReportWorker(entry, { operation: 'review' }, 10000), unavailable);
  }
});

test('deadline failure releases the executor only after the worker exits', async t => {
  const { root } = await fixture(t);
  const executor = await createReportExecutor(root, { ...options(), timeoutMs: 1 });
  assert.deepEqual(await executor.readReviewSummary('review-1'), unavailable);
  assert.deepEqual(await executor.readReviewSummary('review-1'), unavailable);
});

test('external cancellation stops a running worker and accepts a fresh request', async t => {
  const entry = new URL('../reference/agents/stalled-worker.js', import.meta.url);
  const controller = new AbortController();
  const pending = runReportWorker(entry, { operation: 'review' }, 10000, controller.signal);
  controller.abort();
  assert.deepEqual(await pending, unavailable);
  const { root } = await fixture(t);
  const executor = await createReportExecutor(root, options());
  assert.deepEqual(await executor.readReviewSummary('review-1', controller.signal), unavailable);
  assert.equal((await executor.readReviewSummary('review-1')).status, 'available');
});

async function comparisonFixture(t) {
  const { root, parent } = await fixture(t);
  const after = JSON.parse(plan());
  after.operations = [];
  await writeFile(join(root, 'after.json'), JSON.stringify(after));
  const config = { ...options(), reports: [...options().reports, { id: 'after', path: 'after.json' }] };
  return { root, parent, config, executor: await createReportExecutor(root, config) };
}

test('worker compares two distinct registered reports without returning identifiers', async t => {
  const { executor } = await comparisonFixture(t);
  const result = await executor.compareReportSummaries('review-1', 'after');
  assert.equal(result.status, 'available');
  assert.deepEqual(result.operations, { changedGroups: 1, addedOccurrences: 0, removedOccurrences: 1 });
  assert.equal(result.projectIdentityVerified, false);
  assert.equal(result.executionAuthorized, false);
  assert.equal(JSON.stringify(result).includes('private-source'), false);
  assert.equal(JSON.stringify(result).includes('Ed25519'), false);
  for (const pair of [['review-1', 'review-1'], ['review-1', 'unknown'], ['../plan.json', 'after']]) {
    assert.deepEqual(await executor.compareReportSummaries(...pair), unavailable);
  }
});

test('comparison and migration share one worker slot and cancellation boundary', async t => {
  const { executor } = await comparisonFixture(t);
  const controller = new AbortController();
  const pending = executor.compareReportSummaries('review-1', 'after', controller.signal);
  assert.deepEqual(await executor.readReviewSummary('review-1'), unavailable);
  controller.abort();
  assert.deepEqual(await pending, unavailable);
  const review = executor.readReviewSummary('review-1');
  assert.deepEqual(await executor.compareReportSummaries('review-1', 'after'), unavailable);
  assert.equal((await review).status, 'available');
  assert.equal((await executor.compareReportSummaries('review-1', 'after')).status, 'available');
});

test('comparison fails closed for malformed, oversized and hard-linked report files', async t => {
  const { root, parent, executor } = await comparisonFixture(t);
  const path = join(root, 'after.json');
  await writeFile(path, '{');
  assert.deepEqual(await executor.compareReportSummaries('review-1', 'after'), unavailable);
  await writeFile(path, ' '.repeat(1024 * 1024 + 1));
  assert.deepEqual(await executor.compareReportSummaries('review-1', 'after'), unavailable);
  await rm(path);
  const external = join(parent, 'external.json');
  await writeFile(external, plan());
  await link(external, path);
  assert.deepEqual(await executor.compareReportSummaries('review-1', 'after'), unavailable);
});

test('comparison retains original root identity and its configured deadline', async t => {
  const { parent, root, config, executor } = await comparisonFixture(t);
  const short = await createReportExecutor(root, { ...config, timeoutMs: 1 });
  assert.deepEqual(await short.compareReportSummaries('review-1', 'after'), unavailable);
  await rename(root, join(parent, 'old'));
  await mkdir(root);
  await writeFile(join(root, 'plan.json'), plan());
  await writeFile(join(root, 'after.json'), plan());
  assert.deepEqual(await executor.compareReportSummaries('review-1', 'after'), unavailable);
});

test('registered policy evaluation uses built-in rules and never approves source', async t => {
  const { root } = await fixture(t);
  const executor = await createReportExecutor(root, options());
  const result = await executor.checkReportPolicy('review-1');
  assert.equal(result.status, 'available');
  assert.equal(result.policySource, 'built-in');
  assert.equal(result.outcome, 'inconclusive');
  assert.equal(result.reportAuthenticityVerified, false);
  assert.equal(result.sourceRevalidated, false);
  assert.equal(result.executionAuthorized, false);
  assert.equal(JSON.stringify(result).includes('private-source.js'), false);
  assert.deepEqual(await executor.checkReportPolicy('../plan.json'), unavailable);
  assert.deepEqual(await executor.checkReportPolicy('unknown'), unavailable);
});

test('operator policy is validated and pinned for the lifetime of the executor', async t => {
  const { root } = await fixture(t);
  const path = join(root, 'policy.json');
  await writeFile(path, JSON.stringify({ version: 'operator-1', statuses: { Ed25519: 'blocked' } }));
  const executor = await createReportExecutor(root, { ...options(), policyPath: 'policy.json' });
  await writeFile(path, JSON.stringify({ version: 'operator-2', statuses: { Ed25519: 'review' } }));
  const result = await executor.checkReportPolicy('review-1');
  assert.equal(result.status, 'available');
  assert.equal(result.policySource, 'operator');
  assert.equal(result.policyVersion, 'operator-1');
  assert.equal(result.reportedPolicyMatches, false);
  assert.equal(result.outcome, 'blocked');
  assert.equal(result.counts.blocked, 1);
  assert.equal(JSON.stringify(result).includes('policy.json'), false);
  const fresh = await createReportExecutor(root, { ...options(), policyPath: 'policy.json' });
  assert.equal((await fresh.checkReportPolicy('review-1')).outcome, 'inconclusive');
});

test('operator policy rejects outside paths, report aliases, malformed and oversized files and hard links', async t => {
  const { root, parent } = await fixture(t);
  for (const policyPath of [null, '', '../outside.json', join(root, 'policy.json'), 'plan.json', 'PLAN.json']) {
    await assert.rejects(createReportExecutor(root, { ...options(), policyPath }));
  }
  const path = join(root, 'policy.json');
  for (const input of ['{', JSON.stringify({ version: 'bad', statuses: { Ed25519: 'approved' } }), ' '.repeat(65537)]) {
    await writeFile(path, input);
    await assert.rejects(createReportExecutor(root, { ...options(), policyPath: 'policy.json' }), /Operator policy unavailable/);
  }
  await rm(path);
  const outside = join(parent, 'outside.json');
  await writeFile(outside, JSON.stringify({ version: 'valid', statuses: {} }));
  await link(outside, path);
  await assert.rejects(createReportExecutor(root, { ...options(), policyPath: 'policy.json' }), /Operator policy unavailable/);
});

test('policy evaluation shares the worker slot and abort boundary', async t => {
  const { executor } = await comparisonFixture(t);
  const controller = new AbortController();
  const pending = executor.checkReportPolicy('review-1', controller.signal);
  assert.deepEqual(await executor.compareReportSummaries('review-1', 'after'), unavailable);
  controller.abort();
  assert.deepEqual(await pending, unavailable);
  const review = executor.readReviewSummary('review-1');
  assert.deepEqual(await executor.checkReportPolicy('review-1'), unavailable);
  assert.equal((await review).status, 'available');
  assert.equal((await executor.checkReportPolicy('review-1')).status, 'available');
});

test('CBOM export is disabled by default and requires a per-report startup grant', async t => {
  const { root, config } = await comparisonFixture(t);
  const disabled = await createReportExecutor(root, config);
  assert.equal(disabled.cbomExportEnabled, false);
  assert.deepEqual(await disabled.exportReportCbom('review-1'), unavailable);
  const grants = ['review-1'];
  const enabled = await createReportExecutor(root, { ...config, cbomReportIds: grants });
  grants.push('after');
  assert.equal(enabled.cbomExportEnabled, true);
  const result = await enabled.exportReportCbom('review-1');
  assert.equal(result.status, 'available');
  assert.equal(result.format, 'cyclonedx-json');
  assert.equal(result.cbom.specVersion, '1.6');
  assert.equal(result.cbom.components[0].name, 'Ed25519');
  assert.equal(result.executionAuthorized, false);
  assert.equal(result.reportAuthenticityVerified, false);
  assert.equal(result.sourceRevalidated, false);
  assert.equal(JSON.stringify(result).includes('private-source.js'), false);
  for (const id of ['after', 'unknown', '../plan.json']) {
    assert.deepEqual(await enabled.exportReportCbom(id), unavailable);
  }
  assert.equal((await enabled.checkReportPolicy('after')).status, 'available');
});

test('CBOM grants reject invalid, duplicate and unregistered IDs at startup', async t => {
  const { root } = await fixture(t);
  for (const cbomReportIds of [null, undefined, true, 'review-1', {}, ['unknown'],
    ['review-1', 'review-1'], ['../plan.json'], Array(1), Array(33).fill('review-1')]) {
    await assert.rejects(createReportExecutor(root, { ...options(), cbomReportIds }), TypeError);
  }
});

test('CBOM export shares the worker slot, deadline and cancellation boundary', async t => {
  const { root } = await fixture(t);
  const config = { ...options(), cbomReportIds: ['review-1'] };
  const executor = await createReportExecutor(root, config);
  const controller = new AbortController();
  const pending = executor.exportReportCbom('review-1', controller.signal);
  assert.deepEqual(await executor.checkReportPolicy('review-1'), unavailable);
  controller.abort();
  assert.deepEqual(await pending, unavailable);
  const review = executor.readReviewSummary('review-1');
  assert.deepEqual(await executor.exportReportCbom('review-1'), unavailable);
  assert.equal((await review).status, 'available');
  assert.equal((await executor.exportReportCbom('review-1')).status, 'available');
  const short = await createReportExecutor(root, { ...config, timeoutMs: 1 });
  assert.deepEqual(await short.exportReportCbom('review-1'), unavailable);
});

test('CBOM grants do not bypass report size, hard-link and workspace identity checks', async t => {
  const { root, parent } = await fixture(t);
  const executor = await createReportExecutor(root, { ...options(), cbomReportIds: ['review-1'] });
  const path = join(root, 'plan.json');
  await writeFile(path, '{');
  assert.deepEqual(await executor.exportReportCbom('review-1'), unavailable);
  await writeFile(path, ' '.repeat(1024 * 1024 + 1));
  assert.deepEqual(await executor.exportReportCbom('review-1'), unavailable);
  await rm(path);
  const external = join(parent, 'external.json');
  await writeFile(external, plan());
  await link(external, path);
  assert.deepEqual(await executor.exportReportCbom('review-1'), unavailable);
  await rename(root, join(parent, 'old'));
  await mkdir(root);
  await writeFile(path, plan());
  assert.deepEqual(await executor.exportReportCbom('review-1'), unavailable);
});

function responseWorker(value) {
  return new URL('data:text/javascript,' + encodeURIComponent(
    "import { parentPort } from 'node:worker_threads'; parentPort.postMessage(" +
    JSON.stringify(JSON.stringify(value)) + ");"));
}

test('comparison worker response rejects extra fields and inconsistent aggregate counts', async t => {
  const { executor } = await comparisonFixture(t);
  const valid = await executor.compareReportSummaries('review-1', 'after');
  assert.equal(valid.status, 'available');
  const run = value => runReportWorker(responseWorker(value), { operation: 'comparison' }, 10000);
  assert.deepEqual(await run(valid), valid);
  for (const mutate of [
    value => { value.path = 'private-source.js'; },
    value => { value.coverage.before.path = 'private-source.js'; },
    value => { delete value.coverage.before.unreviewedExclusion; },
    value => { value.coverage.before.unreviewedExclusion = 'private-source.js'; },
    value => { value.coverage.before.unreviewedExclusion = true; value.coverage.before.scopeLimited = false; },
    value => { value.provenance.scanner = 'private-source.js'; },
    value => { delete value.provenance.policy; },
    value => { value.operations.changedGroups = 2; },
    value => { value.operations.removedOccurrences = -1; },
    value => { value.operations.removedOccurrences = 4096; value.lexical.removedOccurrences = 1; value.lexical.changedGroups = 1; },
    value => { value.coverage.before.publicSpkiLimited = true; value.coverage.before.analysisIncomplete = false; },
    value => { value.securityRegressionEstablished = true; }
  ]) {
    const forged = structuredClone(valid);
    mutate(forged);
    assert.deepEqual(await run(forged), unavailable);
  }
});

test('Guardian worker response binds policy identity and rejects inconsistent or extra evidence', async t => {
  const { root } = await fixture(t);
  const executor = await createReportExecutor(root, options());
  const valid = await executor.checkReportPolicy('review-1');
  assert.equal(valid.status, 'available');
  const run = (value, activePolicy) => runReportWorker(responseWorker(value),
    { operation: 'policy', activePolicy }, 10000);
  assert.deepEqual(await run(valid), valid);
  for (const mutate of [
    value => { value.path = 'private-source.js'; },
    value => { value.counts.algorithm = 'Ed25519'; },
    value => { delete value.reportedPolicyMatches; },
    value => { value.policyVersion = 'unregistered'; },
    value => { value.policySource = 'operator'; },
    value => { value.outcome = 'blocked'; },
    value => { value.counts.blocked = 2; },
    value => { value.counts.possibleBlocked = 1; value.counts.unresolved = 0; },
    value => { value.counts.lexicalOnly = 4096; },
    value => { value.sourceRevalidated = true; }
  ]) {
    const forged = structuredClone(valid);
    mutate(forged);
    assert.deepEqual(await run(forged), unavailable);
  }
  const operator = { version: 'operator-1', sha256: 'a'.repeat(64) };
  assert.deepEqual(await run(valid, operator), unavailable);
  const blocked = { ...valid, policySource: 'operator', policyVersion: operator.version,
    outcome: 'blocked', counts: { ...valid.counts, blocked: 1 } };
  assert.deepEqual(await run(blocked, operator), blocked);
  assert.deepEqual(await run(blocked), unavailable);
});

test('migration worker response rejects inconsistent evidence, unknown reasons and unauthorized metadata', async t => {
  const { root } = await fixture(t);
  const executor = await createReportExecutor(root, options());
  const valid = await executor.readReviewSummary('review-1');
  assert.equal(valid.status, 'available');
  const run = value => runReportWorker(responseWorker(value), { operation: 'review' }, 10000);
  assert.deepEqual(await run(valid), valid);
  for (const mutate of [
    value => { value.reviewerId = 'private-reviewer'; },
    value => { value.operations.byPurpose.path = 1; },
    value => { value.decisionStatus = 'approved'; },
    value => { value.reasons.push('private-source.js'); },
    value => { value.reasons = ['scope-limited', 'scope-limited']; },
    value => { value.reasons = ['no-operation-evidence']; },
    value => { value.reviewState = 'approved'; },
    value => { value.operations.occurrences = 0; },
    value => { value.operations.reviewGroups = 0; },
    value => { value.operations.byPurpose.signature = 2; },
    value => { value.operations.byReason['explicit-policy-block'] = 1; },
    value => { value.lexical.occurrences = 1; },
    value => { value.dependencies.usageUnconfirmedEntries = 1; },
    value => { value.dependencies.lockfileEntries = 1; },
    value => { value.operations.occurrences = 1048577; },
    value => { value.executionAuthorized = true; }
  ]) {
    const forged = structuredClone(valid);
    mutate(forged);
    assert.deepEqual(await run(forged), unavailable);
  }
});

test('migration worker response preserves legitimate investigation and decision statuses', async t => {
  const { root } = await fixture(t);
  const report = JSON.parse(plan());
  report.operations[0].algorithm = null;
  report.operations[0].status = 'unknown';
  report.coverage.truncated = true;
  report.findings = [{ file: 'private-source.js', line: 2, column: 1,
    algorithm: 'SHA-1', confidence: 'lexical' }];
  const { worklist, snapshot } = prepareMigrationReview(report);
  await writeFile(join(root, 'plan.json'), JSON.stringify({ ...report, worklist, reviewSnapshot: snapshot }));
  const executor = await createReportExecutor(root, options());
  const result = await executor.readReviewSummary('review-1');
  assert.equal(result.status, 'available');
  assert.equal(result.reviewState, 'investigation-required');
  assert.equal(result.operations.investigationGroups, 1);
  assert.equal(result.lexical.occurrences, 1);
  assert.equal(result.coverage.analysisIncomplete, true);
  for (const decisionStatus of ['not-provided', 'current', 'stale', 'invalid']) {
    const response = { ...result, decisionStatus };
    assert.deepEqual(await runReportWorker(responseWorker(response), { operation: 'review' }, 10000), response);
  }
});

test('CBOM worker response rejects unauthorized nested metadata and invalid canonical identities', async t => {
  const { root } = await fixture(t);
  const executor = await createReportExecutor(root, { ...options(), cbomReportIds: ['review-1'] });
  const valid = await executor.exportReportCbom('review-1');
  assert.equal(valid.status, 'available');
  const run = value => runReportWorker(responseWorker(value), { operation: 'cbom' }, 10000);
  assert.deepEqual(await run(valid), valid);
  for (const mutate of [
    value => { value.path = 'private-source.js'; },
    value => { value.cbom.serialNumber = 'urn:uuid:00000000-0000-0000-0000-000000000000'; },
    value => { value.cbom.metadata.timestamp = '2026-01-01T00:00:00.000Z'; },
    value => { value.cbom.metadata.tools.components[0].version = 'private-version'; },
    value => { value.cbom.components[0].evidence = { occurrences: [{ location: 'private-source.js' }] }; },
    value => { value.cbom.components[0]['bom-ref'] = 'crypto:' + 'a'.repeat(64); },
    value => { value.cbom.components[0].name = 'private-algorithm'; },
    value => { value.cbom.components[0].cryptoProperties.algorithmProperties.primitive = 'hash'; },
    value => { value.cbom.components[0].properties[2].value = '0'; },
    value => { value.cbom.components[0].properties.push({ name: 'cryptobridge:purpose', value: 'signature' }); },
    value => { value.cbom.components.push(structuredClone(value.cbom.components[0])); },
    value => { value.cbom.properties.push({ name: 'cryptobridge:scanner-build', value: 'a'.repeat(64) }); },
    value => { value.cbom.properties.push({ name: 'cryptobridge:candidate-groups', value: '[]' }); },
    value => { value.cbom.properties.push({ name: 'cryptobridge:candidate-group-detail', value: 'omitted: group or family limit exceeded' }); },
    value => { value.cbom.properties.push({ name: 'cryptobridge:candidate-location-detail', value: 'omitted: location limit exceeded' }); },
    value => { value.cbom.properties.push({ name: 'cryptobridge:candidate-group-disclosure', value: 'omitted: minimized export' }); },
    value => { value.cbom.properties.find(p => p.name === 'cryptobridge:lexical-findings').value = '4096'; },
    value => { value.cbom.properties.find(p => p.name === 'cryptobridge:unresolved-operations').value = '1'; },
    value => { value.sourceRevalidated = true; }
  ]) {
    const forged = structuredClone(valid);
    mutate(forged);
    assert.deepEqual(await run(forged), unavailable);
  }
  assert.deepEqual(await runReportWorker(responseWorker(valid), { operation: 'unknown' }, 10000), unavailable);
});

test('CBOM parent validation retains canonical parameterized assets and unresolved evidence', async t => {
  const { root } = await fixture(t);
  const report = JSON.parse(plan());
  const operation = (algorithm, purpose, parameters, extra = {}) => ({
    file: 'private-source.js', confidence: 'static-call', algorithm, purpose, parameters, ...extra
  });
  const executor = await createReportExecutor(root, { ...options(), cbomReportIds: ['review-1'] });
  for (const operations of [
    [operation('RSA', 'key-generation', { modulusLength: 3072 })],
    [operation('ML-KEM', 'encapsulation', { parameterSetIdentifier: '768' })],
    [operation('P-256', 'verification', { joseAlgorithm: 'ES256' }, { library: 'jose', algorithmRole: 'allowlist' })],
    [operation('AES-CBC', 'encryption', { parameterSetIdentifier: '128', jweSuite: 'A128CBC-HS256' }, { library: 'jose' })],
    [operation(null, 'signature', undefined, { possibleAlgorithms: ['RSA', 'Ed25519'], possibleAlgorithmsIncomplete: true }),
      operation('none', 'verification'), operation('SHA-256', 'hash')],
    []
  ]) {
    await writeFile(join(root, 'plan.json'), JSON.stringify({ ...report, operations }));
    const result = await executor.exportReportCbom('review-1');
    assert.equal(result.status, 'available');
    assert.equal(JSON.stringify(result).includes('private-source.js'), false);
    const properties = Object.fromEntries(result.cbom.properties.map(property => [property.name, property.value]));
    assert.equal(properties['cryptobridge:candidate-groups'], undefined);
    assert.equal(properties['cryptobridge:candidate-group-detail'], undefined);
    if (operations.some(item => item.algorithm === null)) {
      assert.deepEqual(JSON.parse(properties['cryptobridge:possible-algorithm-counts']), { Ed25519: 1, RSA: 1 });
      assert.equal(properties['cryptobridge:partial-alternative-operations'], '1');
      assert.equal(properties['cryptobridge:unresolved-operations'], '1');
      assert.equal(properties['cryptobridge:candidate-group-disclosure'], 'omitted: minimized export');
      for (const mutate of [
        value => { value.cbom.properties = value.cbom.properties.filter(p => p.name !== 'cryptobridge:candidate-group-disclosure'); },
        value => { value.cbom.properties.find(p => p.name === 'cryptobridge:candidate-group-disclosure').value = 'private'; }
      ]) {
        const forged = structuredClone(result);
        mutate(forged);
        assert.deepEqual(await runReportWorker(responseWorker(forged), { operation: 'cbom' }, 10000), unavailable);
      }
    } else {
      assert.equal(properties['cryptobridge:candidate-group-disclosure'], undefined);
    }
    assert.deepEqual(await runReportWorker(responseWorker(result), { operation: 'cbom' }, 10000), result);
  }
});

function lifecycleWorker(messages, exitCode = 0) {
  const source = "import { parentPort, workerData } from 'node:worker_threads';" +
    "for (const message of " + JSON.stringify(messages) + ") parentPort.postMessage(message);" +
    "setTimeout(() => { Atomics.store(new Int32Array(workerData.marker), 0, 1); process.exitCode = " +
    exitCode + "; parentPort.close(); }, 2000);";
  return new URL('data:text/javascript,' + encodeURIComponent(source));
}

test('malformed or repeated worker messages terminate the worker before subsequent work', { timeout: 60000 }, async t => {
  const { root } = await fixture(t);
  const executor = await createReportExecutor(root, options());
  const valid = await executor.readReviewSummary('review-1');
  assert.equal(valid.status, 'available');
  const encoded = JSON.stringify(valid);
  for (const messages of [
    ['{'], ['x'.repeat(4097)], [42],
    [JSON.stringify({ ...unavailable, path: 'private-source.js' })],
    [JSON.stringify({ ...valid, path: 'private-source.js' })],
    [encoded, encoded], [JSON.stringify(unavailable), encoded]
  ]) {
    const marker = new SharedArrayBuffer(4);
    assert.deepEqual(await runReportWorker(lifecycleWorker(messages),
      { operation: 'review', marker }, 10000), unavailable);
    assert.equal(Atomics.load(new Int32Array(marker), 0), 0);
  }
  assert.equal((await executor.readReviewSummary('review-1')).status, 'available');
});

test('worker result requires clean exit and validation exceptions stay within the executor', { timeout: 30000 }, async t => {
  const { root } = await fixture(t);
  const executor = await createReportExecutor(root, options());
  const valid = await executor.readReviewSummary('review-1');
  assert.equal(valid.status, 'available');
  for (const [message, code, expected] of [
    [JSON.stringify(unavailable), 0, unavailable],
    [JSON.stringify(valid), 0, valid],
    [JSON.stringify(valid), 1, unavailable]
  ]) {
    const marker = new SharedArrayBuffer(4);
    assert.deepEqual(await runReportWorker(lifecycleWorker([message], code),
      { operation: 'review', marker }, 10000), expected);
    assert.equal(Atomics.load(new Int32Array(marker), 0), 1);
  }
  const policy = await executor.checkReportPolicy('review-1');
  assert.equal(policy.status, 'available');
  const marker = new SharedArrayBuffer(4);
  assert.deepEqual(await runReportWorker(lifecycleWorker([JSON.stringify(policy)]),
    { operation: 'policy', activePolicy: null, marker }, 10000), unavailable);
  assert.equal(Atomics.load(new Int32Array(marker), 0), 0);
  assert.equal((await executor.checkReportPolicy('review-1')).status, 'available');
});

test('CBOM grants capture indexed authority before asynchronous startup and ignore caller iterators', async t => {
  const { root, config } = await comparisonFixture(t);
  const grants = ['review-1'];
  grants[Symbol.iterator] = function* () { yield 'after'; };
  const pending = createReportExecutor(root, { ...config, cbomReportIds: grants });
  grants[0] = 'after';
  const executor = await pending;
  assert.equal(executor.cbomExportEnabled, true);
  assert.deepEqual(await executor.exportReportCbom('after'), unavailable);
  assert.equal((await executor.exportReportCbom('review-1')).status, 'available');

  const changing = ['review-1'];
  let reads = 0;
  Object.defineProperty(changing, 0, {
    get() { return ++reads === 1 ? 'review-1' : 'after'; }
  });
  const captured = await createReportExecutor(root, { ...config, cbomReportIds: changing });
  assert.equal(reads, 1);
  assert.deepEqual(await captured.exportReportCbom('after'), unavailable);
  assert.equal((await captured.exportReportCbom('review-1')).status, 'available');

  const empty = [];
  empty[Symbol.iterator] = function* () { yield 'after'; };
  const disabled = await createReportExecutor(root, { ...config, cbomReportIds: empty });
  assert.equal(disabled.cbomExportEnabled, false);
  assert.deepEqual(await disabled.exportReportCbom('after'), unavailable);
});

test('CBOM grants reject inherited, sparse and unregistered indexed entries even with a valid iterator', async t => {
  const { root } = await fixture(t);
  const inherited = Array(1);
  Object.setPrototypeOf(inherited, Object.assign(Object.create(Array.prototype), { 0: 'review-1' }));
  for (const grants of [inherited, Array(1), ['unknown'], ['review-1', 'review-1'], Array(33)]) {
    grants[Symbol.iterator] = function* () { yield 'review-1'; };
    await assert.rejects(createReportExecutor(root, { ...options(), cbomReportIds: grants }), TypeError);
  }
});
