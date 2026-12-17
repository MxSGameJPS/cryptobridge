import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, cp, rm, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { analyzeSource } from '../packages/scanner/semantic.js';

const fixtures = new URL('../reviews/claude-opus-fase1-r4-evidence/fixtures/adv/', import.meta.url);
const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const policy = fileURLToPath(new URL('../policies/example.json', import.meta.url));

function check(root, mode, status) {
  const run = spawnSync(process.execPath, [cli, 'check', root, '--policy', policy, '--' + mode], {
    encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024
  });
  assert.ifError(run.error);
  assert.equal(run.status, status, run.stderr || run.stdout);
  const report = JSON.parse(run.stdout);
  assert.equal(report.check.mode, mode);
  assert.equal(report.check.incomplete, true);
  assert.equal(report.check.outcome, status === 1 ? 'blocked' : 'inconclusive');
  assert.ok(report.semanticSkipped.some(item => item.reason === 'crypto-acquisition-unresolved'));
  return report;
}

test('R4-01 original acquisition fixtures no longer produce favorable checks', async t => {
  for (const id of ['a01', 'a02', 'a03', 'a04', 'a05', 'a06', 'a08', 'b01', 'b02', 'b04']) {
    await t.test(id, async () => {
      const root = await mkdtemp(join(tmpdir(), 'cryptobridge-acquisition-'));
      try {
        await cp(new URL(id + '/', fixtures), root, { recursive: true });
        for (const mode of ['strict', 'investigative']) {
          const report = check(root, mode, 2);
          assert.deepEqual(report.operations, []);
        }
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    });
  }
});

test('R4-01 retains direct evidence and definite-block precedence', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-acquisition-block-'));
  try {
    await writeFile(join(root, 'package.json'), '{"name":"acquisition-block","version":"1.0.0","private":true}');
    await writeFile(join(root, 'a.mjs'), "import { createHash } from 'node:crypto'; createHash('md5'); const root = globalThis;");
    for (const mode of ['strict', 'investigative']) {
      const report = check(root, mode, 1);
      assert.deepEqual(report.operations.map(item => item.algorithm), ['MD5']);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('R4-01 recognizes ambiguous acquisition without fabricating operations', () => {
  for (const source of [
    "const g = self; consume(g);",
    "const g = (window); consume(g);",
    "globalThis[key].subtle.digest(algorithm, data);",
    "import { createRequire as make } from 'node:module'; const load = make(import.meta.url);",
    "import * as mod from 'module'; const load = mod.createRequire(import.meta.url);",
    "process['getBuiltinModule'](name);",
    "import(moduleName);",
    "require(moduleName);",
    "import('node:crypto').then(consume);",
    "export * from 'node:crypto';",
    "eval(source);"
  ]) {
    const result = analyzeSource('fixture.mjs', source);
    assert.equal(result.status, 'parsed', source);
    assert.equal(result.unresolvedCryptoAcquisition, true, source);
    assert.deepEqual(result.operations, [], source);
  }
});

test('R4-01 ignores resolved access, shadowed names, unrelated literal imports and type-only exports', () => {
  for (const source of [
    "globalThis.crypto.subtle.digest('SHA-256', data);",
    "typeof window; globalThis.fetch(url);",
    "const globalThis = fake; const g = globalThis; g.crypto.subtle.digest(algorithm, data);",
    "function f(window, self, process, eval) { consume(window, self); process.getBuiltinModule(name); eval(source); }",
    "import { createRequire } from 'other'; createRequire(url);",
    "import('node:path');",
    "const c = await import('node:crypto'); c.createHash('sha256');",
    "export { value } from './local.js';",
    "export type { KeyObject } from 'node:crypto';",
    "type Root = typeof globalThis;"
  ]) {
    const result = analyzeSource('fixture.ts', source);
    assert.equal(result.status, 'parsed', source);
    assert.equal(result.unresolvedCryptoAcquisition, undefined, source);
  }
});
