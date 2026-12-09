import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, symlink, link, rename, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, parse } from 'node:path';
import { prepareMigrationReview } from '../packages/migration/snapshot.js';
import { createReportWorkspace } from '../packages/agents/workspace.js';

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
  const parent = await mkdtemp(join(tmpdir(), 'cb-report-workspace-'));
  t.after(() => rm(parent, { recursive: true, force: true }));
  const root = join(parent, 'authorized');
  await mkdir(join(root, 'reports'), { recursive: true });
  await writeFile(join(root, 'reports', 'plan.json'), plan());
  await writeFile(join(parent, 'outside.json'), plan());
  return { root, parent };
}

const options = () => ({ reports: [{ id: 'review-1', path: 'reports/plan.json' }] });

test('registered report yields only verified minimized summary without modifying files', async t => {
  const { root } = await fixture(t);
  const path = join(root, 'reports', 'plan.json');
  const before = await readFile(path, 'utf8');
  const config = options();
  const workspace = await createReportWorkspace(root, config);
  config.reports[0].path = '../outside.json';
  const result = await workspace.readReviewSummary('review-1');
  assert.equal(result.status, 'available');
  assert.equal(result.operations.groups, 1);
  assert.equal(result.executionAuthorized, false);
  assert.equal(JSON.stringify(result).includes('private-source.js'), false);
  assert.equal(await readFile(path, 'utf8'), before);
  assert.equal(Object.isFrozen(workspace), true);
  assert.deepEqual(Object.keys(workspace), ['readReviewSummary']);
});

test('unregistered IDs and path-shaped requests return the same fixed failure', async t => {
  const { root, parent } = await fixture(t);
  const workspace = await createReportWorkspace(root, options());
  for (const id of ['missing', '../outside.json', 'reports/plan.json', join(parent, 'outside.json'),
    'review-1/..', 'review-1\\..', 'review-1\0', 'constructor', 1, null]) {
    assert.deepEqual(await workspace.readReviewSummary(id), unavailable);
  }
});

test('configuration rejects traversal, absolute paths, Windows aliases and duplicate entries', async t => {
  const { root } = await fixture(t);
  for (const path of ['../outside.json', 'reports/../plan.json', '/tmp/plan.json', 'C:/plan.json',
    'reports\\plan.json', 'reports//plan.json', 'reports/./plan.json', 'reports/.secret.json',
    'reports/CON.json', 'reports/COM1.json', 'reports/a./plan.json', 'reports/a:stream.json',
    'reports/a%2fplan.json', 'node_modules/plan.json', 'reports/plan.txt']) {
    await assert.rejects(createReportWorkspace(root, { reports: [{ id: 'r', path }] }), TypeError);
  }
  for (const reports of [[], Array(33).fill(options().reports[0]),
    [...options().reports, { id: 'review-1', path: 'other.json' }],
    [...options().reports, { id: 'review-2', path: 'REPORTS/PLAN.json' }]]) {
    await assert.rejects(createReportWorkspace(root, { reports }), TypeError);
  }
  await assert.rejects(createReportWorkspace('.', options()), TypeError);
  await assert.rejects(createReportWorkspace(parse(root).root, options()), TypeError);
});

test('file and directory symbolic links do not expose reports outside the workspace', async t => {
  const { root, parent } = await fixture(t);
  try {
    await symlink(join(parent, 'outside.json'), join(root, 'linked.json'), 'file');
    await symlink(parent, join(root, 'redirected'), process.platform === 'win32' ? 'junction' : 'dir');
  } catch (error) {
    if (['EPERM', 'EACCES', 'ENOSYS'].includes(error.code)) { t.skip('Symbolic link creation unavailable'); return; }
    throw error;
  }
  const workspace = await createReportWorkspace(root, { reports: [
    { id: 'file-link', path: 'linked.json' }, { id: 'dir-link', path: 'redirected/outside.json' }] });
  assert.deepEqual(await workspace.readReviewSummary('file-link'), unavailable);
  assert.deepEqual(await workspace.readReviewSummary('dir-link'), unavailable);
});

test('hard-linked report files are rejected even when their contents are valid', async t => {
  const { root, parent } = await fixture(t);
  await link(join(parent, 'outside.json'), join(root, 'hard.json'));
  const workspace = await createReportWorkspace(root, { reports: [{ id: 'hard', path: 'hard.json' }] });
  assert.deepEqual(await workspace.readReviewSummary('hard'), unavailable);
});

test('root replacement cannot silently expand the existing workspace authority', async t => {
  const { root, parent } = await fixture(t);
  const workspace = await createReportWorkspace(root, options());
  await rename(root, join(parent, 'old'));
  await mkdir(join(root, 'reports'), { recursive: true });
  await writeFile(join(root, 'reports', 'plan.json'), plan());
  assert.deepEqual(await workspace.readReviewSummary('review-1'), unavailable);
});

test('missing, oversized, malformed and inconsistent reports do not disclose errors', async t => {
  const { root } = await fixture(t);
  const workspace = await createReportWorkspace(root, options());
  const path = join(root, 'reports', 'plan.json');
  for (const content of ['not-json', 'null', '{}', 'x'.repeat(1024 * 1024 + 1),
    JSON.stringify({ ...JSON.parse(plan()), reviewSnapshot: null })]) {
    await writeFile(path, content);
    assert.deepEqual(await workspace.readReviewSummary('review-1'), unavailable);
  }
  await rm(path);
  assert.deepEqual(await workspace.readReviewSummary('review-1'), unavailable);
});

test('report registrations capture indexed fields once and ignore caller iterators', async t => {
  const { root } = await fixture(t);
  const reports = options().reports;
  const entry = reports[0];
  let idReads = 0, pathReads = 0;
  Object.defineProperty(entry, 'id', { get() { return ++idReads === 1 ? 'review-1' : 'other'; } });
  Object.defineProperty(entry, 'path', { get() { return ++pathReads === 1 ? 'reports/plan.json' : '../outside.json'; } });
  reports[Symbol.iterator] = function* () { yield { id: 'other', path: 'reports/plan.json' }; };
  const pending = createReportWorkspace(root, { reports });
  reports[0] = { id: 'other', path: 'reports/plan.json' };
  const workspace = await pending;
  assert.equal(idReads, 1);
  assert.equal(pathReads, 1);
  assert.equal((await workspace.readReviewSummary('review-1')).status, 'available');
  assert.deepEqual(await workspace.readReviewSummary('other'), unavailable);
  const inherited = Array(1);
  Object.setPrototypeOf(inherited, Object.assign(Object.create(Array.prototype), { 0: options().reports[0] }));
  for (const invalid of [Array(1), inherited, Array(33)]) {
    invalid[Symbol.iterator] = function* () { yield options().reports[0]; };
    await assert.rejects(createReportWorkspace(root, { reports: invalid }), TypeError);
  }
});
