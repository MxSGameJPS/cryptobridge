import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildRuntimePackage } from '../scripts/runtime-package.js';
import { scan } from '../packages/scanner/index.js';

test('packaged Runtime self-inventory retains native call sites and unresolved suite attribution', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'cryptobridge-self-inventory-'));
  const target = join(temp, 'package');
  try {
    const manifest = await buildRuntimePackage(target);
    assert.equal(manifest.dependencies, undefined);
    const result = await scan(target, { exclude: ['doc', 'package.json'], includeTests: false });
    assert.equal(result.coverage.truncated, false);
    assert.deepEqual(result.skipped, []);
    assert.deepEqual(result.semanticSkipped, []);
    assert.deepEqual(result.lexicalSkipped, []);
    const file = 'packages/providers/node.js';
    const operations = result.operations.filter(item => item.file === file && item.library === 'node:crypto');
    assert.deepEqual(operations.map(item => [item.method, item.purpose]), [
      ['generateKeyPairSync', 'key-generation'],
      ['sign', 'signature'],
      ['sign', 'signature'],
      ['verify', 'verification'],
      ['verify', 'verification'],
      ['encapsulate', 'encapsulation'],
      ['decapsulate', 'decapsulation']
    ]);
    const lines = (await readFile(join(target, file), 'utf8')).split('\n');
    for (const item of operations) {
      assert.equal(item.confidence, 'static-call');
      assert.equal(item.algorithm, null);
      assert.equal(item.possibleAlgorithms?.length ?? 0, 0);
      assert.ok(lines[item.line - 1].slice(item.column - 1).startsWith('crypto.' + item.method + '('));
    }
    const lexical = new Set(result.findings.filter(item => item.file === file && item.context === 'string').map(item => item.algorithm));
    for (const family of ['Ed25519', 'P-256', 'SHA-256', 'ML-DSA', 'ML-KEM']) {
      assert.ok(lexical.has(family), family);
    }
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});
