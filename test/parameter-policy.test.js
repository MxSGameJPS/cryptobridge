import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { evaluate, policy } from '../packages/policy/index.js';
import { parsePolicySource, blockedOperations } from '../packages/policy/custom.js';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { summarizePolicyCheck } from '../packages/agents/policy-check.js';
import { migrationWorklist } from '../packages/migration/evidence.js';

const rules = [
  { algorithm: 'RSA', purpose: 'key-generation', minModulusLength: 2048 },
  { algorithm: 'DSA', purpose: 'key-generation', minModulusLength: 2048 },
  { algorithm: 'RSA', purpose: 'encryption', allowedRsaPadding: ['RSA_PKCS1_OAEP_PADDING'] }
];
const input = { version: 'parameter-test-1', statuses: {}, parameterRules: rules };
const active = parsePolicySource(JSON.stringify(input));
const header = "import { generateKeyPairSync, publicEncrypt, constants } from 'node:crypto';\n";
const analyze = source => analyzeSource('app.mjs', header + source).operations;

test('opt-in parameter rules distinguish explicit weak and strong configurations', () => {
  const operations = analyze("generateKeyPairSync('rsa', { modulusLength: 1024 });\n" +
    "generateKeyPairSync('rsa', { modulusLength: 4096 });\n" +
    "generateKeyPairSync('dsa', { modulusLength: 1024, divisorLength: 160 });\n" +
    "publicEncrypt({ key: pk, padding: constants.RSA_PKCS1_PADDING }, b);\n" +
    "publicEncrypt({ key: pk, padding: constants.RSA_PKCS1_OAEP_PADDING }, b);");
  assert.equal(operations.length, 5);
  const baseline = evaluate(operations);
  assert.deepEqual(baseline.map(item => item.status), Array(5).fill('review'));
  const assessed = evaluate(operations, active);
  assert.deepEqual(assessed.map(item => item.status), ['blocked', 'review', 'blocked', 'blocked', 'review']);
  assert.deepEqual(assessed.map(item => item.parameterAssessment.status),
    ['blocked', 'meets-rule', 'blocked', 'blocked', 'meets-rule']);
  assert.equal(blockedOperations(assessed).length, 3);
  assert.deepEqual(evaluate(assessed, policy), baseline);
  assert.ok(Object.isFrozen(active.parameterRules) && Object.isFrozen(active.parameterRules[2].allowedRsaPadding));
  assert.equal(summarizePolicyCheck({ schemaVersion: '1.1', operations: assessed, findings: [] }, active).counts.blocked, 3);
});

test('unknown parameters do not establish compliance or override a definite block', () => {
  const [known] = analyze("generateKeyPairSync('rsa', { modulusLength: 4096 });");
  const unknown = [
    { ...known, parameters: {} }, { ...known, method: 'sign' },
    { ...known, library: 'other' }, { ...known, parameters: { modulusLength: 0 } }
  ];
  for (const item of unknown) {
    const [result] = evaluate([item], active);
    assert.equal(result.status, 'unknown');
    assert.equal(result.parameterAssessment.status, 'unknown');
    assert.equal(blockedOperations([result]).length, 0);
    assert.equal(migrationWorklist({ operations: [result], findings: [] }).operations[0].review.state, 'investigation-required');
  }
  const blocked = parsePolicySource(JSON.stringify({ ...input, statuses: { RSA: 'blocked' } }));
  assert.equal(evaluate(unknown, blocked)[0].status, 'blocked');
  for (const item of [{ ...known, confidence: 'lexical' }, { ...known, algorithmRole: 'allowlist' }]) {
    assert.equal(evaluate([item], active)[0].parameterAssessment, undefined);
  }
  assert.equal(evaluate([{ ...known, algorithm: null }], active)[0].status, 'unknown');
});

test('parameter policy rejects malformed, ambiguous and duplicate rules', () => {
  for (const parameterRules of [null, {}, [rules[0], rules[0]],
    [{ ...rules[0], minModulusLength: -1 }], [{ ...rules[0], minModulusLength: 65537 }],
    [{ ...rules[0], extra: true }], [{ ...rules[0], algorithm: 'AES' }],
    [{ ...rules[2], allowedRsaPadding: [] }], [{ ...rules[2], allowedRsaPadding: ['OAEP'] }],
    [{ ...rules[2], allowedRsaPadding: ['RSA_NO_PADDING', 'RSA_NO_PADDING'] }]]) {
    assert.throws(() => parsePolicySource(JSON.stringify({ ...input, parameterRules })), /parameter policy/i);
  }
  assert.throws(() => parsePolicySource('{"version":"x","statuses":{},"parameterRules":[{"algorithm":"RSA","purpose":"key-generation","minModulusLength":1024,"minModulusLength":2048}]}'), /Duplicate policy property/);
  assert.equal(parsePolicySource('{"version":"legacy","statuses":{}}').parameterRules, undefined);
});

test('explicit parameter policy is fail-closed in both CLI check modes', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-parameter-policy-'));
  const run = promisify(execFile);
  const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
  try {
    await writeFile(join(root, 'package.json'), '{}');
    const path = join(root, 'policy.json');
    await writeFile(path, JSON.stringify(input));
    for (const [source, code, outcome] of [
      ["generateKeyPairSync('rsa', { modulusLength: size });", 2, 'inconclusive'],
      ["generateKeyPairSync('rsa', { modulusLength: 1024 });", 1, 'blocked']
    ]) {
      await writeFile(join(root, 'app.mjs'), header + source);
      for (const mode of ['--strict', '--investigative']) {
        await assert.rejects(run(process.execPath, [cli, 'check', root, '--policy', path, mode]), error => {
          assert.equal(error.code, code, error.stderr || error.message);
          const report = JSON.parse(error.stdout);
          assert.equal(report.check.outcome, outcome);
          assert.equal(report.check.unresolvedParameters, code === 2 ? 1 : 0);
          const summary = summarizePolicyCheck(report, active);
          assert.equal(summary.outcome, outcome);
          assert.equal(summary.counts.blocked, code === 1 ? 1 : 0);
          return true;
        });
      }
    }
  } finally { await rm(root, { recursive: true, force: true }); }
});
