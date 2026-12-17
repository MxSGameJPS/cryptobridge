import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { evaluate } from '../packages/policy/index.js';
import { parsePolicySource, blockedOperations } from '../packages/policy/custom.js';
import { summarizePolicyCheck } from '../packages/agents/policy-check.js';
import { migrationWorklist } from '../packages/migration/evidence.js';

const source = "import { webcrypto } from 'node:crypto';\n" +
  "webcrypto.subtle.generateKey({ name: 'RSA-PSS', hash: 'SHA-1' }, false, usages);\n" +
  "webcrypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, usages);";
const active = input => parsePolicySource(JSON.stringify({ version: 'configured-hash-fixture', statuses: {}, ...input }));
const report = operations => ({ schemaVersion: '1.1', operations, findings: [] });
const evidence = () => analyzeSource('app.mjs', source).operations;

test('Guardian evaluates configured hashes separately and blocks only explicit matching policy rules', () => {
  const items = evidence();
  assert.equal(items.length, 2);
  const baseline = evaluate(items);
  assert.deepEqual(baseline.map(item => item.status), ['review', 'verify-context']);
  assert.deepEqual(baseline[0].configuredHashAssessment, { algorithm: 'SHA-1', status: 'review', risk: 'high' });
  assert.equal(baseline[0].policyContext, undefined);
  const custom = active({ statuses: { 'SHA-1': 'blocked' }, rules: [
    { algorithm: 'SHA-256', purpose: 'key-import', status: 'blocked' }
  ] });
  const assessed = evaluate(items, custom);
  assert.equal(blockedOperations(assessed).length, 2);
  assert.deepEqual(assessed.map(item => item.algorithm), ['RSA', 'HMAC']);
  assert.equal(assessed[1].configuredHashAssessment.policyContext, 'key-import');
  assert.deepEqual(evaluate(assessed), baseline);
  assert.equal(evaluate(items, active({ statuses: { RSA: 'blocked', 'SHA-1': 'verify-context' } }))[0].status, 'blocked');
  const contextual = active({ rules: [{ algorithm: 'SHA-1', purpose: 'signature', status: 'blocked' }] });
  assert.equal(evaluate(items, contextual)[0].status, 'review');
});

test('Guardian ignores forged assessments and unsupported configured hash contexts', () => {
  const [item] = evidence();
  const custom = active({ statuses: { 'SHA-1': 'blocked' } });
  for (const invalid of [
    { ...item, library: 'node:crypto' }, { ...item, method: 'sign' },
    { ...item, purpose: 'signature' }, { ...item, algorithmRole: 'allowlist' },
    { ...item, confidence: 'lexical' }, { ...item, parameters: { configuredHash: 'MD5' } }
  ]) {
    const [result] = evaluate([{ ...invalid, configuredHashAssessment: { algorithm: 'SHA-1', status: 'blocked' } }], custom);
    assert.equal(result.configuredHashAssessment, undefined);
    assert.notEqual(result.status, 'blocked');
  }
  const projection = summarizePolicyCheck(report([{ ...item, algorithmRole: 'allowlist' }]), custom);
  assert.equal(projection.status, 'available');
  assert.equal(projection.counts.blocked, 0);
});

test('Configured hash policy blocks agree across CLI, MCP and migration', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-configured-policy-'));
  const run = promisify(execFile);
  const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
  const configuration = { version: 'configured-hash-fixture', statuses: { 'SHA-1': 'blocked' } };
  const custom = active(configuration);
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'app.mjs'), source);
    const policyPath = join(root, 'policy.json');
    await writeFile(policyPath, JSON.stringify(configuration));
    let checked;
    try {
      await run(process.execPath, [cli, 'check', root, '--policy', policyPath]);
      assert.fail('expected policy block');
    } catch (error) {
      assert.equal(error.code, 1, error.stderr || error.message);
      checked = JSON.parse(error.stdout);
    }
    assert.equal(checked.check.outcome, 'blocked');
    assert.equal(checked.blockedOperations.length, 1);
    assert.equal(checked.blockedOperations[0].configuredHashAssessment.algorithm, 'SHA-1');
    const summary = summarizePolicyCheck(checked, custom);
    assert.equal(summary.status, 'available');
    assert.equal(summary.outcome, 'blocked');
    assert.equal(summary.counts.blocked, 1);
    assert.ok(!JSON.stringify(summary).includes('SHA-1'));
    const worklist = migrationWorklist(checked);
    const blocked = worklist.operations.find(item => item.algorithm === 'RSA');
    assert.equal(blocked.priority, 'policy-review');
    assert.equal(blocked.configuredHashAssessment.status, 'blocked');
    assert.ok(blocked.review.reasons.includes('explicit-policy-block'));
    assert.equal(blocked.review.executionAuthorized, false);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
