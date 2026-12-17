import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, cp, rm, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { analyzeSource } from '../packages/scanner/semantic.js';

const fixtures = new URL('../reviews/claude-opus-fase1-r5-evidence/fixtures/', import.meta.url);
const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const policy = fileURLToPath(new URL('../policies/example.json', import.meta.url));

function check(root, mode, expected) {
  const run = spawnSync(process.execPath, [cli, 'check', root, '--policy', policy, '--' + mode], {
    encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024
  });
  assert.ifError(run.error);
  assert.equal(run.status, expected, run.stderr || run.stdout);
  return JSON.parse(run.stdout);
}

test('R5-01 original TypeScript fixtures retain operation evidence in both modes', async t => {
  for (const [name, strict, investigative, method] of [
    ['m1_dynamic-ts', 2, 0, 'createHash'],
    ['m2_concat-ts', 1, 1, 'createHash'],
    ['m8_jwt-ts', 2, 0, 'sign']
  ]) {
    await t.test(name, async t => {
      const root = await mkdtemp(join(tmpdir(), 'cryptobridge-r5-'));
      t.after(() => rm(root, { recursive: true, force: true }));
      await cp(new URL('eq/' + name + '/', fixtures), root, { recursive: true });
      for (const [mode, expected] of [['strict', strict], ['investigative', investigative]]) {
        const report = check(root, mode, expected);
        assert.ok(report.operations.some(item => item.method === method));
        if (strict === 1) assert.ok(report.blockedOperations.some(item => item.method === method));
        else assert.ok(report.operations.some(item => item.method === method && item.algorithm === null));
      }
    });
  }
});

test('R5-01 ordinary and type-only import-equals bindings do not invent evidence', async t => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-r5-benign-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(join(root, 'package.json'), '{"name":"control","version":"0.1.0","type":"commonjs"}');
  await writeFile(join(root, 'a.ts'), "import fs = require('fs'); export const read = fs.readFileSync;");
  for (const mode of ['strict', 'investigative']) {
    const report = check(root, mode, 0);
    assert.deepEqual(report.operations, []);
    assert.deepEqual(report.semanticSkipped, []);
  }
  for (const source of [
    "import type c = require('crypto'); type Key = c.KeyObject;",
    "namespace A { export const x = 1; } import local = A; local.x;",
    "import c = require('crypto'); function f(c) { c.createHash(value); }"
  ]) {
    const result = analyzeSource('a.ts', source);
    assert.equal(result.status, 'parsed', source);
    assert.deepEqual(result.operations, [], source);
    assert.equal(result.unresolvedCryptoAcquisition, undefined, source);
  }
  assert.equal(analyzeSource('a.ts', "export import c = require('crypto');").unresolvedCryptoAcquisition, true);
});

test('R5-02 direct Node global and process acquisitions retain evidence or uncertainty', async t => {
  for (const [name, expectedIncomplete] of [['c01', false], ['c18', false], ['c02', true], ['c23', true], ['c06', true]]) {
    const root = await mkdtemp(join(tmpdir(), 'cryptobridge-r5-root-'));
    t.after(() => rm(root, { recursive: true, force: true }));
    await cp(new URL('acq/' + name + '/', fixtures), root, { recursive: true });
    const report = check(root, 'strict', 2);
    if (expectedIncomplete) assert.ok(report.semanticSkipped.some(item => item.reason === 'crypto-acquisition-unresolved'), name);
    else assert.ok(report.operations.some(item => item.method === 'digest' && item.algorithm === null), name);
  }
  for (const source of [
    "function f(global, process) { global.crypto.subtle.digest(a, b); process.getBuiltinModule(name); }",
    "import process from 'other'; process.getBuiltinModule(name);",
    "import type process from 'node:process'; type P = typeof process;"
  ]) {
    const result = analyzeSource('a.ts', source);
    assert.deepEqual(result.operations, [], source);
    assert.equal(result.unresolvedCryptoAcquisition, undefined, source);
  }
});
