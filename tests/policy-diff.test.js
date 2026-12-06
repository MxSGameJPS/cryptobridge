import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { loadPolicy, blockedOperations } from '../packages/policy/custom.js';
import { evaluate } from '../packages/policy/index.js';
import { compareReports } from '../packages/reports/diff.js';

test('custom policies override known classifications and reject typos', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-policy-'));
  const path = join(root, 'policy.json');
  try {
    await writeFile(path, JSON.stringify({ version: 'local-1', statuses: { MD5: 'blocked' } }));
    const custom = await loadPolicy(path);
    assert.match(custom.sha256, /^[a-f0-9]{64}$/);
    const findings = evaluate([
      { algorithm: 'MD5', confidence: 'lexical' },
      { algorithm: 'MD5', confidence: 'static-call' }
    ], custom);
    assert.equal(blockedOperations(findings).length, 1);
    await writeFile(path, JSON.stringify({ version: 'local-2', statuses: { MD55: 'blocked' } }));
    await assert.rejects(loadPolicy(path), /Unknown algorithm/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('report comparison ignores line movement but counts added operations', () => {
  const item = { file: 'auth.js', algorithm: 'P-256', library: 'jsonwebtoken', method: 'sign', purpose: 'signature' };
  const before = { schemaVersion: '1.1', policyVersion: '0.3.0', coverage: { truncated: false }, findings: [], operations: [{ ...item, line: 1 }] };
  const after = { ...before, operations: [{ ...item, line: 4 }, { ...item, line: 9 }] };
  assert.equal(compareReports(before, { ...before, operations: [{ ...item, line: 8 }] }).operationChanges.length, 0);
  assert.equal(compareReports(before, after).operationChanges[0].change, 1);
});
