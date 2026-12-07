import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { evaluate, policy } from '../packages/policy/index.js';
import { loadPolicy, blockedOperations } from '../packages/policy/custom.js';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { migrationWorklist } from '../packages/migration/evidence.js';

async function withPolicy(run) {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-context-policy-'));
  try {
    await run(async input => {
      const path = join(root, 'policy.json');
      await writeFile(path, JSON.stringify({ version: 'fixture', statuses: {}, ...input }));
      return loadPolicy(path);
    });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test('review CB-10 separates weak signature digests from generic hash evidence', () => {
  const source = "import * as c from 'node:crypto'; c.createHash('md5'); c.createSign('sha1'); c.createVerify('md5'); c.sign('sha256', p, k);";
  const result = evaluate(analyzeSource('app.js', source).operations);
  assert.deepEqual(result.map(item => item.status), ['review', 'blocked', 'blocked', 'verify-context']);
  assert.deepEqual(result.map(item => item.risk), ['high', 'high', 'high', undefined]);
  assert.equal(result[1].policyContext, 'signature-digest');
  assert.equal(blockedOperations(result).length, 2);
  const mention = evaluate([{ algorithm: 'MD5', confidence: 'lexical', purpose: 'signature' }])[0];
  assert.equal(mention.status, 'review');
  assert.equal(mention.policyContext, undefined);
  assert.equal(migrationWorklist({ operations: result, findings: [] }).operations.filter(item => item.risk === 'high').length, 3);
});

test('review CB-10 contextual rules preserve possible algorithm uncertainty', () => {
  const [result] = evaluate([{ algorithm: null, confidence: 'static-call', purpose: 'signature',
    possibleAlgorithms: ['SHA-1', 'SHA-256'] }]);
  assert.equal(result.status, 'unknown');
  assert.equal(result.possibleAlgorithmStatuses[0].status, 'blocked');
  assert.equal(result.possibleAlgorithmStatuses[0].policyContext, 'signature');
  assert.equal(blockedOperations([result]).length, 0);
});

test('review CB-10 accepts declared custom families and deterministic contextual overrides', async () => {
  await withPolicy(async load => {
    const custom = await load({ families: ['Vendor-KEM'], statuses: { 'Vendor-KEM': 'review', MD5: 'verify-context', DES: 'blocked' },
      risks: { 'Vendor-KEM': 'unknown' }, rules: [
        { algorithm: 'MD5', purpose: 'signature', status: 'blocked' },
        { algorithm: 'Vendor-KEM', purpose: 'encapsulation', status: 'blocked' }
      ] });
    const items = evaluate([
      { algorithm: 'MD5', confidence: 'static-call', purpose: 'verification' },
      { algorithm: 'MD5', confidence: 'static-call', purpose: 'signature' },
      { algorithm: 'Vendor-KEM', confidence: 'static-call', purpose: 'encapsulation' },
      { algorithm: 'DES', confidence: 'static-call', purpose: 'encryption' },
      { algorithm: 'none', confidence: 'static-call', purpose: 'verification' }
    ], custom);
    assert.deepEqual(items.map(item => item.status), ['verify-context', 'blocked', 'blocked', 'blocked', 'blocked']);
    assert.equal(items[0].risk, 'high');
    assert.equal(items[2].risk, 'unknown');
    assert.equal(custom.baseVersion, policy.version);
    assert.match(custom.sha256, /^[a-f0-9]{64}$/);
    assert.ok(Object.isFrozen(custom) && Object.isFrozen(custom.rules) && Object.isFrozen(custom.rules[0]));
  });
});

test('review CB-10 rejects undeclared families, unsafe names and ambiguous rules', async () => {
  await withPolicy(async load => {
    const rule = { algorithm: 'MD5', purpose: 'hash', status: 'blocked' };
    for (const input of [
      { statuses: { MD55: 'blocked' } },
      { families: ['constructor'], statuses: { constructor: 'blocked' } },
      { families: ['bad name'], statuses: { 'bad name': 'blocked' } },
      { families: ['missing'] },
      { risks: { MD5: 'safe' } },
      { rules: [rule, rule] },
      { rules: [{ ...rule, purpose: 'typo' }] },
      { rules: [{ ...rule, algorithm: 'missing' }] },
      { rules: [{ ...rule, extra: true }] }
    ]) await assert.rejects(load(input), /policy|family|rule/i);
  });
});
