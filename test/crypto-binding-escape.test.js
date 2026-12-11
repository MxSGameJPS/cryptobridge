import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { scan } from '../packages/scanner/index.js';

const fixtures = new URL('../reviews/claude-opus-fase1-r3-evidence/fixtures/esc/', import.meta.url);
const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const policyPath = fileURLToPath(new URL('../policies/example.json', import.meta.url));

test('R3-01 original escaped handles are explicit incomplete coverage, not invented calls', async t => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-escape-'));
  try {
    await writeFile(join(root, 'package.json'), '{"name":"escape-fixture","version":"1.0.0","private":true}');
    for (let i = 1; i <= 11; i++) {
      await t.test('e' + i, async () => {
        const source = await readFile(new URL('e' + i + '/a.mjs', fixtures), 'utf8');
        await writeFile(join(root, 'source.mjs'), source);
        const run = spawnSync(process.execPath, [cli, 'check', root, '--policy', policyPath, '--strict'], {
          encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024
        });
        assert.ifError(run.error);
        assert.equal(run.status, 2, run.stderr || run.stdout);
        const report = JSON.parse(run.stdout);
        assert.equal(report.check.outcome, 'inconclusive');
        const escaped = report.semanticSkipped.some(item => item.reason === 'crypto-binding-escape');
        assert.equal(escaped, i !== 10);
        if (i <= 9) assert.deepEqual(report.operations, []);
        if (i === 10) assert.equal(report.operations[0].algorithm, null);
      });
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('R3-01 retains safe aliases, feature probes, constants and shadowing', () => {
  for (const source of [
    "import * as c from 'node:crypto'; const alias = c; alias.createHash('sha256');",
    "import { createHash as hash } from 'node:crypto'; hash('sha256');",
    "import * as c from 'node:crypto'; if (typeof c.encapsulate === 'function') c.getHashes(); const x = c.constants.RSA_NO_PADDING;",
    "import * as c from 'node:crypto'; function local(c) { return wrap(c); } c.createHash('sha256');",
    "const crypto = {subtle: {}}; wrap(crypto);",
    "import type { KeyObject } from 'node:crypto'; let key: KeyObject;"
  ]) {
    const report = analyzeSource('fixture.ts', source);
    assert.equal(report.status, 'parsed', source);
    assert.equal(report.escapedCryptoBinding, undefined, source);
  }
});

test('R3-01 retains resolved operations in mixed files and marks the Web Crypto bridge', async () => {
  const source = "import * as c from 'node:crypto'; c.createHash('md5'); consume(c);";
  const result = analyzeSource('fixture.mjs', source);
  assert.equal(result.escapedCryptoBinding, true);
  assert.deepEqual(result.operations.map(item => item.algorithm), ['MD5']);
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-escape-bridge-'));
  try {
    const bridge = await readFile(new URL('../packages/bridge/webcrypto.js', import.meta.url), 'utf8');
    await writeFile(join(root, 'webcrypto.js'), bridge);
    const report = await scan(root);
    assert.deepEqual(report.semanticSkipped, [{ file: 'webcrypto.js', reason: 'crypto-binding-escape' }]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('R3-01 gate preserves definite policy blocks and escaped coverage in both modes', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-escape-gate-'));
  try {
    await writeFile(join(root, 'package.json'), '{"name":"escape-gate","version":"1.0.0","private":true}');
    for (const [source, status, outcome] of [
      ["import * as c from 'node:crypto'; consume(c);", 2, 'inconclusive'],
      ["import * as c from 'node:crypto'; c.createHash('md5'); consume(c);", 1, 'blocked']
    ]) {
      await writeFile(join(root, 'source.mjs'), source);
      for (const mode of ['strict', 'investigative']) {
        const run = spawnSync(process.execPath, [cli, 'check', root, '--policy', policyPath, '--' + mode], {
          encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024
        });
        assert.ifError(run.error);
        assert.equal(run.status, status, run.stderr || run.stdout);
        const report = JSON.parse(run.stdout);
        assert.equal(report.check.mode, mode);
        assert.equal(report.check.outcome, outcome);
        assert.equal(report.check.incomplete, true);
        assert.ok(report.semanticSkipped.some(item => item.reason === 'crypto-binding-escape'));
        assert.deepEqual(report.operations.map(item => item.algorithm), status === 1 ? ['MD5'] : []);
      }
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
