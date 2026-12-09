import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { evaluate, policy } from '../packages/policy/index.js';
import { loadPolicy, blockedOperations, parsePolicySource } from '../packages/policy/custom.js';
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

test('Guardian reassessment discards stale policy-derived fields and preserves evidence', async () => {
  await withPolicy(async load => {
    const oldPolicy = await load({ risks: { 'SHA-256': 'high' }, rules: [
      { algorithm: 'SHA-256', purpose: 'signature', status: 'blocked' }
    ] });
    const evidence = { algorithm: 'SHA-256', confidence: 'static-call', purpose: 'signature', file: 'app.js', line: 3 };
    const [old] = evaluate([evidence], oldPolicy);
    assert.equal(old.status, 'blocked');
    assert.equal(old.risk, 'high');
    assert.equal(old.policyContext, 'signature');
    const [current] = evaluate([{ ...old, possibleAlgorithmStatuses: [{ algorithm: 'MD5', status: 'blocked' }] }]);
    assert.deepEqual(current, { ...evidence, status: 'verify-context' });
    assert.deepEqual(blockedOperations([current]), []);
    assert.equal(old.status, 'blocked');
    const unresolved = { ...evidence, algorithm: null, possibleAlgorithms: ['SHA-256', 'MD5'] };
    const prior = evaluate([unresolved], oldPolicy);
    const next = evaluate(prior);
    assert.deepEqual(next, evaluate([unresolved]));
    assert.equal(next[0].status, 'unknown');
    assert.deepEqual(next[0].possibleAlgorithmStatuses.map(item => item.status), ['verify-context', 'blocked']);
    assert.equal(blockedOperations(next).length, 0);
    assert.deepEqual(evaluate([{ ...unresolved, possibleAlgorithms: undefined, possibleAlgorithmStatuses: prior[0].possibleAlgorithmStatuses }]),
      [{ ...unresolved, possibleAlgorithms: undefined, status: 'unknown' }]);
  });
});

test('Guardian does not coerce unresolved null into a custom family named null', async () => {
  await withPolicy(async load => {
    const active = await load({ families: ['null'], statuses: { null: 'blocked' }, risks: { null: 'high' } });
    const [unresolved, known, candidate] = evaluate([
      { algorithm: null, confidence: 'static-call', purpose: 'signature' },
      { algorithm: 'null', confidence: 'static-call', purpose: 'signature' },
      { algorithm: null, confidence: 'static-call', purpose: 'signature', possibleAlgorithms: ['null'] }
    ], active);
    assert.deepEqual(unresolved, { algorithm: null, confidence: 'static-call', purpose: 'signature', status: 'unknown' });
    assert.equal(known.status, 'blocked');
    assert.equal(known.risk, 'high');
    assert.equal(candidate.status, 'unknown');
    assert.deepEqual(candidate.possibleAlgorithmStatuses, [{ algorithm: 'null', status: 'blocked', risk: 'high' }]);
    assert.deepEqual(blockedOperations([unresolved, known, candidate]), [known]);
  });
});

test('Guardian rejects duplicate JSON properties before accepting policy semantics', () => {
  for (const source of [
    '{"version":"first","version":"second","statuses":{}}',
    '{"version":"fixture","statuses":{},"statuses":{"MD5":"blocked"}}',
    '{"version":"fixture","statuses":{"MD5":"blocked","MD5":"review"}}',
    '{"version":"fixture","statuses":{"MD5":"blocked","\\u004dD5":"review"}}',
    '{"version":"fixture","statuses":{},"risks":{"MD5":"high","MD5":"unknown"}}',
    '{"version":"fixture","statuses":{},"rules":[{"algorithm":"MD5","purpose":"hash","status":"blocked","status":"review"}]}'
  ]) assert.throws(() => parsePolicySource(source), /Duplicate policy property/);
  const valid = parsePolicySource('{"version":"fixture","statuses":{"\\u004dD5":"blocked"},"rules":[{"algorithm":"MD5","purpose":"hash","status":"review"},{"algorithm":"MD5","purpose":"signature","status":"blocked"}]}');
  assert.equal(valid.statuses.MD5, 'blocked');
  assert.equal(valid.rules.filter(rule => rule.algorithm === 'MD5').length, 2);
  assert.equal(valid.rules.filter(rule => rule.algorithm === 'SHA-1').length, 4);
  assert.throws(() => parsePolicySource('{"version":"fixture","statuses":{},}'), SyntaxError);
  assert.throws(() => parsePolicySource('{"version":"fixture","statuses":{},"rules":' + '['.repeat(65) + '0' + ']'.repeat(65) + '}'), /nesting limit/);
});

test('Guardian duplicate check treats escaped string punctuation as data', () => {
  const value = 'invalid"\\{[}:name';
  const source = JSON.stringify({ version: 'fixture', statuses: {}, rules: [], families: [value] });
  assert.throws(() => parsePolicySource(source), /Invalid custom family declaration/);
  const duplicate = '{"version":"fixture","statuses":{},"rules":[{"algorithm":"MD5","purpose":"hash","status":"review","extra":' +
    JSON.stringify(value) + ',"status":"blocked"}]}';
  assert.doesNotThrow(() => JSON.parse(duplicate));
  assert.throws(() => parsePolicySource(duplicate), /Duplicate policy property/);
  const long = JSON.stringify({ version: 'fixture', statuses: {}, families: ['\\'.repeat(30000)] });
  assert.throws(() => parsePolicySource(long), /Invalid custom family declaration/);
});
