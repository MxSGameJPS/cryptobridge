import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scan } from '../packages/scanner/index.js';

test('review residual FN-20–22 recognizes limited literal declarations and helpers', () => {
  for (const [body, expected] of [
    ["var alg = 'md5'; createHash(alg);", 'MD5'],
    ["function alg() { return 'md5'; } createHash(alg());", 'MD5'],
    ["createHash(['m', 'd5'].join(''));", 'MD5'],
    ["const alg = 'md5' as const; createHash(alg);", 'MD5'],
    ["var alg = 'md5'; alg = 'sha256'; createHash(alg);", null],
    ["var alg = 'md5'; function change() { alg = 'sha256'; } createHash(alg);", null],
    ["function alg() { return 'md5'; } alg = other; createHash(alg());", null],
    ["function alg() { sideEffect(); return 'md5'; } createHash(alg());", null],
    ["createHash(['m', dynamic].join(''));", null]
  ]) {
    const report = analyzeSource('fixture.ts', "import { createHash } from 'node:crypto';\n" + body);
    assert.equal(report.status, 'parsed', body);
    assert.deepEqual(report.operations.map(item => item.algorithm), [expected], body);
  }
});

test('review residual FN-28/29 recognizes explicit third-party import binding', () => {
  const cases = [
    ["import CryptoJS from 'crypto-js'; CryptoJS.MD5(x);", ['MD5']],
    ["import { SHA256 } from 'crypto-js'; SHA256(x);", ['SHA-256']],
    ["import forge from 'node-forge'; forge.pki.rsa.generateKeyPair({ bits: 1024 });", ['RSA']],
    ["function f(CryptoJS) { CryptoJS.MD5(x); }", []],
    ["const forge = {}; forge.pki.rsa.generateKeyPair({ bits: 1024 });", []]
  ];
  for (const [source, expected] of cases) {
    const report = analyzeSource('fixture.mjs', source);
    assert.equal(report.status, 'parsed', source);
    assert.deepEqual(report.operations.map(item => item.algorithm), expected, source);
  }
});

test('review residual FN-34 analyzes standalone and supported passive components with original source positions', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-markup-'));
  try {
    const code = "import { createHash } from 'node:crypto';\ncreateHash('md5');";
    for (const [name, source] of [
      ['a.vue', '<script>\n' + code + '\n</script>'],
      ['b.svelte', '<script lang="ts">\n' + code + '\n</script>'],
      ['c.astro', '---\n' + code + '\n---'],
      ['d.html', '<script>\n' + code + '\n</script>'],
      ['e.vue', '<!-- <script>\n' + code + '\n</script> -->'],
      ['f.vue', '<template>example</template><script>\n' + code + '\n</script>'],
      ['g.html', '<script type="application/json">\n' + code + '\n</script>'],
      ['h.vue', '<template><p>{{ value }}</p></template><script>\n' + code + '\n</script>']
    ]) await writeFile(join(root, name), source);
    const report = await scan(root);
    assert.deepEqual(report.operations.map(item => [item.file, item.line, item.algorithm]), [
      ['a.vue', 3, 'MD5'], ['b.svelte', 3, 'MD5'], ['c.astro', 3, 'MD5'], ['d.html', 3, 'MD5'], ['f.vue', 3, 'MD5']
    ]);
    assert.equal(report.coverage.unsupportedSources, 8);
    assert.equal(report.coverage.filesParsed, 5);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
