import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createReportExecutor } from '../packages/agents/executor.js';
import { exportRegisteredCbom } from '../packages/agents/cbom-export.js';
import { validateCbomResponse } from '../packages/agents/cbom-response.js';
import { summarizePolicyCheck } from '../packages/agents/policy-check.js';
import { prepareMigrationReview } from '../packages/migration/snapshot.js';
import { compareReports } from '../packages/reports/diff.js';
import { toCbom } from '../packages/reports/cbom.js';
import { project, installed } from './adapter-fixtures.js';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const policyPath = fileURLToPath(new URL('../policies/example.json', import.meta.url));
const source = `const b = require('bcryptjs');
const cookie = require('cookie-signature');
b.hash(value, 10);
b.compare(value, stored);
b.genSalt(10);
cookie.sign(value, secret);
`;
const files = versions => ({
  'app/package.json': { name: 'fixture', version: '1.0.0', private: true },
  'app/index.js': source,
  ...(versions ? { 'app/package-lock.json': installed(['bcryptjs', versions[0]], ['cookie-signature', versions[1]]) } : {})
});

function run(args, status) {
  const result = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 30000, maxBuffer: 4 * 1024 * 1024 });
  assert.ifError(result.error);
  assert.equal(result.status, status, result.stderr || result.stdout);
  return result.stdout;
}

const states = [
  ['verified', ['2.4.3', '1.2.2'], 0, { staticOperations: 4, unresolvedOperations: 0 }, 0],
  ['unverified', null, 2, { staticOperations: 4, unresolvedOperations: 4 }, 1],
  ['unsupported', ['9.0.0', '1.0.0'], 2, { staticOperations: 0, unresolvedOperations: 0 }, 1]
];

for (const [name, versions, status, counts, skips] of states) {
  test('CLI, API and MCP agree on a ' + name + ' project', async () => {
    await project(files(versions), async root => {
      const app = join(root, 'app');
      const report = JSON.parse(run(['scan', app], status));
      assert.equal(report.operations.length, counts.staticOperations);
      assert.equal(report.operations.filter(item => item.algorithm === null).length, counts.unresolvedOperations);
      assert.equal(report.semanticSkipped.length, skips);
      assert.equal(report.inventory.adapterEvidence, undefined);
      assert.equal(report.inventory.digests, undefined);

      const executor = await createReportExecutor(root, { reports: [], projects: [{ id: 'app', path: 'app' }] });
      const summary = await executor.scanProject('app');
      assert.equal(summary.status, 'available');
      assert.equal(summary.counts.staticOperations, counts.staticOperations);
      assert.equal(summary.counts.unresolvedOperations, counts.unresolvedOperations);
      assert.equal(summary.coverage.semanticSkips, skips);
      assert.equal(JSON.stringify(summary).includes('bcrypt'), false);
    });
  });
}

test('verified adapter operations flow through CBOM, policy, plan, diff and migration', async () => {
  await project(files(['2.4.3', '1.2.2']), async root => {
    const app = join(root, 'app');
    const report = JSON.parse(run(['scan', app], 0));
    const reportPath = join(root, 'report.json.txt');
    await writeFile(reportPath, JSON.stringify(report));

    const bom = JSON.parse(run(['cbom', reportPath], 0));
    const described = bom.components.map(component => [component.name,
      component.properties.find(item => item.name === 'cryptobridge:purpose')?.value,
      component.cryptoProperties.algorithmProperties?.primitive]).sort();
    assert.deepEqual(described, [['HMAC', 'mac', 'mac'], ['bcrypt', 'password-hashing', 'kdf'],
      ['bcrypt', 'password-verification', 'kdf'], ['bcrypt', 'salt-generation', undefined]]);
    assert.match(run(['cbom', reportPath, '--xml'], 0), /<name>bcrypt<\/name>/);

    const registered = exportRegisteredCbom(report);
    assert.equal(registered.status, 'available');
    assert.equal(registered.cbom.components.length, 4);
    assert.equal(validateCbomResponse(structuredClone(registered)).status, 'available');
    for (const [from, to] of [['SHA-256', 'SHA-512'], ['mac', 'signature']]) {
      const forged = structuredClone(registered);
      const component = forged.cbom.components.find(item => item.name === 'HMAC');
      component.properties.find(item => item.value === from).value = to;
      assert.equal(validateCbomResponse(forged).status, 'unavailable', from);
    }

    const checked = JSON.parse(run(['check', app, '--policy', policyPath, '--strict'], 0));
    assert.equal(checked.policyBaseVersion, '0.6.2');
    assert.equal(checked.check.incomplete, false);
    assert.equal(checked.operations.every(item => item.status === 'verify-context'), true);
    assert.equal(summarizePolicyCheck(report).status, 'available');

    const planned = JSON.parse(run(['plan', app], 0));
    assert.equal(Array.isArray(planned.migration), true);
    const migration = prepareMigrationReview(report);
    assert.equal(migration.worklist.analysisIncomplete, false);
    for (const item of migration.worklist.operations) assert.equal(typeof item.action, 'string', item.purpose);

    assert.deepEqual(compareReports(report, report).warnings, []);
    assert.equal(JSON.parse(run(['diff', reportPath, reportPath], 0)).warnings.length, 0);
  });
});

test('an unverified operation never becomes a confirmed component', async () => {
  await project(files(null), async root => {
    const report = JSON.parse(run(['scan', join(root, 'app')], 2));
    assert.deepEqual(toCbom(report).components, []);
    const candidates = toCbom(report, { includeCandidateComponents: true }).components;
    for (const component of candidates) assert.match(component['bom-ref'], /^crypto-candidate:/);
    assert.equal(exportRegisteredCbom(report).cbom.components.length, 0);
  });
});

test('custom policy accepts the new purposes', async () => {
  const { loadPolicy } = await import('../packages/policy/custom.js');
  await project({ 'policy.json': { version: 'adapter-1', statuses: {}, rules: ['password-hashing', 'password-verification', 'salt-generation']
    .map(purpose => ({ algorithm: 'bcrypt', purpose, status: 'blocked' })) } }, async root => {
    await assert.doesNotReject(async () => loadPolicy(join(root, 'policy.json')));
  });
});
