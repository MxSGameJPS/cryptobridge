import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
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

test('comparison warns on unreviewed exclusions without treating root infrastructure as incomplete', () => {
  const base = { schemaVersion: '1.1', coverage: { truncated: false }, findings: [], operations: [],
    unsupportedFiles: [{ kind: 'configuration' }], scopeExclusions: [] };
  for (const [path, reason, expected] of [
    ['node_modules', 'infrastructure', false],
    ['src/node_modules', 'infrastructure', true],
    ['dist', 'generated-directory', true],
    ['linked', 'symbolic-link', true]
  ]) {
    const changed = { ...base, scopeExclusions: [{ path, reason }] };
    for (const [before, after, side] of [[base, changed, 'after'], [changed, base, 'before']]) {
      const diff = compareReports(before, after);
      assert.deepEqual(diff.warnings, expected ? [side + ' report has incomplete or unknown coverage'] : []);
      assert.equal(diff.scopeWarnings.length, 2);
      assert.deepEqual(diff.operationChanges, []);
      assert.deepEqual(diff.lexicalChanges, []);
    }
  }
});

test('CLI diff retains the Codex D-01 exclusion warning and exit contract', async t => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-diff-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
  function run(...args) {
    const result = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 60000 });
    assert.ifError(result.error);
    assert.ok([0, 2].includes(result.status), result.stderr);
    return { exit: result.status, value: JSON.parse(result.stdout) };
  }
  let before;
  for (const [label, folder, expected] of [
    ['base', null, 0], ['root', 'node_modules/lib', 0],
    ['nested', 'src/node_modules/lib', 2], ['generated', 'dist', 2]
  ]) {
    const project = join(root, label);
    await mkdir(project);
    await writeFile(join(project, 'package.json'), '{"name":"control","version":"0.1.0","type":"module"}');
    await writeFile(join(project, 'main.mjs'), 'export const value=1;\n');
    if (folder) {
      await mkdir(join(project, folder), { recursive: true });
      await writeFile(join(project, folder, 'sample.js'), 'export const a=0;\n');
    }
    const scan = run('scan', project);
    const file = join(root, label + '.json');
    await writeFile(file, JSON.stringify(scan.value));
    before ??= file;
    const diff = run('diff', before, file);
    assert.equal(diff.exit, expected, label);
    assert.deepEqual(diff.value.warnings, expected ? ['after report has incomplete or unknown coverage'] : []);
    assert.deepEqual(diff.value.operationChanges, []);
    assert.deepEqual(diff.value.lexicalChanges, []);
  }
});

test('R5-04 legacy report without exclusions is inconclusive in either comparison direction', async t => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-legacy-diff-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const legacy = { schemaVersion: '1.1', coverage: { truncated: false }, findings: [], operations: [] };
  const current = { ...legacy, scopeExclusions: [] };
  const oldFile = join(root, 'legacy.json');
  const newFile = join(root, 'current.json');
  await writeFile(oldFile, JSON.stringify(legacy));
  await writeFile(newFile, JSON.stringify(current));
  const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
  assert.deepEqual(compareReports(current, current).warnings, []);
  for (const [before, after, side] of [[oldFile, newFile, 'before'], [newFile, oldFile, 'after']]) {
    const run = spawnSync(process.execPath, [cli, 'diff', before, after], { encoding: 'utf8', timeout: 30000 });
    assert.ifError(run.error);
    assert.equal(run.status, 2, run.stderr || run.stdout);
    const value = JSON.parse(run.stdout);
    assert.deepEqual(value.warnings, [side + ' report has incomplete or unknown coverage']);
    assert.deepEqual(value.operationChanges, []);
  }
});
