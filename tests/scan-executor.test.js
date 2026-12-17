import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rename, rm, link } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createReportExecutor } from '../packages/agents/executor.js';

const unavailable = { schemaVersion: '1.0', status: 'unavailable', approvalRequired: true, executionAuthorized: false };
const source = "import { createHash } from 'node:crypto'; createHash('sha256');";

async function fixture(t) {
  const parent = await mkdtemp(join(tmpdir(), 'cb-scan-executor-'));
  t.after(() => rm(parent, { recursive: true, force: true }));
  const root = join(parent, 'workspace');
  await mkdir(join(root, 'project'), { recursive: true });
  await writeFile(join(root, 'project', 'private-source.js'), source);
  await writeFile(join(root, 'report.json'), '{}');
  const config = { reports: [{ id: 'report-1', path: 'report.json' }],
    projects: [{ id: 'source-1', path: 'project' }], scanTimeoutMs: 30000 };
  return { parent, root, config };
}

test('source grants enable only count-only scanning of registered projects', async t => {
  const { root, config } = await fixture(t);
  const disabled = await createReportExecutor(root, { reports: config.reports });
  assert.equal(disabled.projectScanEnabled, false);
  assert.deepEqual(await disabled.scanProject('source-1'), unavailable);
  const executor = await createReportExecutor(root, config);
  config.projects[0].path = '..';
  assert.equal(executor.projectScanEnabled, true);
  const result = await executor.scanProject('source-1');
  assert.equal(result.status, 'available');
  assert.equal(result.counts.staticOperations, 1);
  assert.equal(result.coverage.filesRead, 1);
  assert.equal(result.outcome, 'inconclusive');
  assert.equal(result.executionAuthorized, false);
  assert.equal(JSON.stringify(result).includes('private-source'), false);
  assert.equal(JSON.stringify(result).includes('SHA-256'), false);
  for (const id of ['report-1', 'project', '../project', 'unknown', null, 1]) {
    assert.deepEqual(await executor.scanProject(id), unavailable);
  }
  assert.deepEqual(await executor.readReviewSummary('source-1'), unavailable);
});

test('source and report operations share one slot with cancellation and recovery', async t => {
  const { root, config } = await fixture(t);
  const executor = await createReportExecutor(root, config);
  const controller = new AbortController();
  const pending = executor.scanProject('source-1', controller.signal);
  assert.deepEqual(await executor.scanProject('source-1'), unavailable);
  assert.deepEqual(await executor.checkReportPolicy('report-1'), unavailable);
  controller.abort();
  assert.deepEqual(await pending, unavailable);
  assert.deepEqual(await executor.scanProject('source-1', controller.signal), unavailable);
  assert.deepEqual(await executor.scanProject('source-1', {}), unavailable);
  const report = executor.checkReportPolicy('report-1');
  assert.deepEqual(await executor.scanProject('source-1'), unavailable);
  await report;
  assert.equal((await executor.scanProject('source-1')).status, 'available');
});

test('source worker observes its separate deadline and rejects invalid startup options', async t => {
  const { root, config } = await fixture(t);
  const short = await createReportExecutor(root, { ...config, scanTimeoutMs: 1 });
  assert.deepEqual(await short.scanProject('source-1'), unavailable);
  assert.deepEqual(await short.scanProject('source-1'), unavailable);
  for (const scanTimeoutMs of [0, 30001, null, NaN, '15000', 1.5]) {
    await assert.rejects(createReportExecutor(root, { ...config, scanTimeoutMs }), TypeError);
  }
  await assert.rejects(createReportExecutor(root, { ...config, scanWorker: './arbitrary.js' }), TypeError);
  await assert.rejects(createReportExecutor(root, { ...config, projects: [{ id: 'p', path: '../outside' }] }), TypeError);
});

test('source worker rejects replacement of the registered project', async t => {
  const { root, config } = await fixture(t);
  const executor = await createReportExecutor(root, config);
  await rename(join(root, 'project'), join(root, 'old'));
  await mkdir(join(root, 'project'));
  await writeFile(join(root, 'project', 'replacement.js'), source);
  assert.deepEqual(await executor.scanProject('source-1'), unavailable);
});

test('source worker rejects replacement of the authorized workspace', async t => {
  const { root, parent, config } = await fixture(t);
  const executor = await createReportExecutor(root, config);
  await rename(root, join(parent, 'old'));
  await mkdir(join(root, 'project'), { recursive: true });
  await writeFile(join(root, 'project', 'replacement.js'), source);
  assert.deepEqual(await executor.scanProject('source-1'), unavailable);
});

test('source worker preserves skipped hard links without exposing paths', async t => {
  const { root, parent, config } = await fixture(t);
  await writeFile(join(parent, 'outside.js'), source);
  await link(join(parent, 'outside.js'), join(root, 'project', 'linked.js'));
  const executor = await createReportExecutor(root, config);
  const result = await executor.scanProject('source-1');
  assert.equal(result.status, 'available');
  assert.equal(result.coverage.filesRead, 1);
  assert.equal(result.coverage.skippedEntries, 1);
  assert.equal(result.coverage.analysisIncomplete, true);
  assert.equal(JSON.stringify(result).includes('linked.js'), false);
});


test('source-only executor grants no report authority and rejects empty sessions', async t => {
  const { root, config } = await fixture(t);
  const executor = await createReportExecutor(root, { reports: [], projects: config.projects });
  assert.equal(executor.reportAccessEnabled, false);
  assert.equal(executor.projectScanEnabled, true);
  assert.equal(executor.cbomExportEnabled, false);
  assert.deepEqual(await executor.readReviewSummary('report-1'), unavailable);
  assert.deepEqual(await executor.checkReportPolicy('report-1'), unavailable);
  assert.deepEqual(await executor.compareReportSummaries('report-1', 'other'), unavailable);
  assert.deepEqual(await executor.exportReportCbom('report-1'), unavailable);
  assert.equal((await executor.scanProject('source-1')).status, 'available');
  await assert.rejects(createReportExecutor(root, { reports: [] }), TypeError);
  await assert.rejects(createReportExecutor(root, { reports: [], projects: config.projects,
    cbomReportIds: ['report-1'] }), TypeError);
  await assert.rejects(createReportExecutor(root, { reports: [], projects: config.projects,
    policyPath: 'report.json' }), TypeError);
});

test('executor captures project grants before asynchronous report registration', async t => {
  const { root, config } = await fixture(t);
  await mkdir(join(root, 'other'));
  const pending = createReportExecutor(root, config);
  config.projects[0].id = 'other';
  config.projects[0].path = 'other';
  config.scanTimeoutMs = 1;
  config.policyPath = 'missing.json';
  const executor = await pending;
  assert.deepEqual(await executor.scanProject('other'), unavailable);
  const result = await executor.scanProject('source-1');
  assert.equal(result.status, 'available');
  assert.equal(result.counts.staticOperations, 1);
  assert.equal(result.executionAuthorized, false);
});
