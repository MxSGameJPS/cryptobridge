import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { scan } from '../packages/scanner/index.js';

const prefix = "import { createHash } from 'node:crypto';\n";
function algorithms(source) {
  const result = analyzeSource('fixture.mjs', prefix + source);
  assert.equal(result.status, 'parsed');
  return result.operations.map(item => item.algorithm);
}

test('literal if branches exclude only unselected expression statements', () => {
  assert.deepEqual(algorithms([
    "if (false) createHash('md5');",
    "if (((true))) createHash('sha256'); else createHash('md5');",
    "if (false) { createHash('md5'); createHash('sha1'); } else createHash('sha384');",
    "createHash('sha512');"
  ].join('\n')), ['SHA-256', 'SHA-384', 'SHA-512']);
});

test('unknown conditions and branches with declarations remain conservative', () => {
  assert.deepEqual(algorithms([
    "if (flag) createHash('md5'); else createHash('sha1');",
    "const flag2 = false; if (flag2) createHash('md5');",
    "if ('false') createHash('sha1');",
    "if (false) { function helper() { createHash('md5'); } helper(); }",
    "if (false) { const value = createHash('sha256'); }",
    "while (false) createHash('md5');"
  ].join('\n')), ['MD5', 'SHA-1', 'MD5', 'SHA-1', 'MD5', 'SHA-256', 'MD5']);
});

test('literal unreachable calls preserve lexical evidence and source locations', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-unreachable-'));
  try {
    await writeFile(join(root, 'fixture.mjs'), prefix + "if (false) createHash('md5');\ncreateHash('sha256');");
    const result = await scan(root);
    assert.deepEqual(result.operations.map(item => [item.algorithm, item.line]), [['SHA-256', 3]]);
    assert.ok(result.findings.some(item => item.algorithm === 'MD5' && item.line === 2 && item.confidence === 'lexical'));
    assert.equal(result.coverage.truncated, false);
    assert.deepEqual(result.semanticSkipped, []);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
