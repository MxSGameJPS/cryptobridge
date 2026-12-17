import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { scan } from '../packages/scanner/index.js';

async function fixture(files, run) {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-escaped-'));
  try {
    for (const [file, source] of Object.entries(files)) await writeFile(join(root, file), source);
    await run(await scan(root));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test('escaped algorithm literals retain lexical and semantic evidence at source locations', async () => {
  const source = [
    "import { createHash } from 'node:crypto';",
    "createHash('\\u006d\\u0064\\u0035');",
    "const algorithm = '\\x53HA-1';",
    "const other = '\\u{52}SA';",
    "const mode = " + String.fromCharCode(96) + "\\x41ES-256-GCM" + String.fromCharCode(96) + ";"
  ].join('\n');
  await fixture({ 'a.mjs': source }, result => {
    assert.deepEqual(result.operations.map(item => item.algorithm), ['MD5']);
    assert.deepEqual(result.findings.map(item => [item.algorithm, item.line, item.context]), [
      ['MD5', 2, 'string'], ['SHA-1', 3, 'string'], ['RSA', 4, 'string'], ['AES-GCM', 5, 'string']
    ]);
    assert.equal(result.findings[0].column, 13);
    assert.ok(result.findings.every(item => item.confidence === 'lexical' && item.fileRole === 'source'));
    assert.equal(result.coverage.truncated, false);
  });
});

test('escape recovery does not evaluate code, decode comments or duplicate raw evidence', async () => {
  const tick = String.fromCharCode(96);
  const source = [
    "// \\u006d\\u0064\\u0035",
    "const raw = '\\\\u006d\\\\u0064\\\\u0035';",
    "const longer = '\\x52SA label';",
    "const combined = '\\x6d' + 'd5';",
    "const tag = String.raw" + tick + "\\x52SA" + tick + ";",
    "const none = '\\x6eone';",
    "const existing = 'MD5';",
    "const escaped = '\\x52SA';"
  ].join('\n');
  await fixture({ 'a.js': source, 'invalid.js': "const broken = ; const x = '\\x52SA';" }, result => {
    assert.deepEqual(result.findings.map(item => [item.file, item.line, item.algorithm]), [
      ['a.js', 7, 'MD5'], ['a.js', 8, 'RSA']
    ]);
    assert.equal(result.operations.length, 0);
    assert.ok(result.semanticSkipped.some(item => item.file === 'invalid.js' && item.reason === 'parse-error'));
  });
});

test('escaped lexical recovery shares the per-file finding limit with raw matches', async () => {
  const source = "const raw = 'MD5';\n" + Array.from({ length: 2000 }, () => "'\\x52SA';").join('\n');
  await fixture({ 'a.js': source }, result => {
    assert.equal(result.findings.length, 2000);
    assert.equal(result.findings.filter(item => item.algorithm === 'RSA').length, 1999);
    assert.equal(result.coverage.truncated, true);
    assert.deepEqual(result.lexicalSkipped, [{ file: 'a.js', reason: 'finding-limit' }]);
  });
});
