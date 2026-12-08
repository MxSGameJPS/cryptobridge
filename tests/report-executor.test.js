import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rename, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { prepareMigrationReview } from '../packages/migration/snapshot.js';
import { createReportExecutor, runReportWorker } from '../packages/agents/executor.js';

const unavailable = { schemaVersion: '1.0', status: 'unavailable', approvalRequired: true, executionAuthorized: false };

function plan() {
  const report = { schemaVersion: '1.1', scannerVersion: '0.1.0', scannerBuild: 'a'.repeat(64),
    policyVersion: '0.6.0', policyBaseVersion: '0.6.0', policySha256: null, findings: [],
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
  assert.deepEqual(Object.keys(executor), ['readReviewSummary']);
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
  assert.deepEqual(await runReportWorker(entry, {}, 100), unavailable);
});

test('worker exceptions and oversized responses are reduced to fixed unavailable metadata', async () => {
  for (const name of ['failed-worker.js', 'oversized-worker.js']) {
    const entry = new URL('../reference/agents/' + name, import.meta.url);
    assert.deepEqual(await runReportWorker(entry, {}, 10000), unavailable);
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
  const pending = runReportWorker(entry, {}, 10000, controller.signal);
  controller.abort();
  assert.deepEqual(await pending, unavailable);
  const { root } = await fixture(t);
  const executor = await createReportExecutor(root, options());
  assert.deepEqual(await executor.readReviewSummary('review-1', controller.signal), unavailable);
  assert.equal((await executor.readReviewSummary('review-1')).status, 'available');
});
