import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { cpus, platform, arch, totalmem } from 'node:os';
import assert from 'node:assert/strict';

const scanner = new URL('../packages/scanner/index.js', import.meta.url).href;
const child = "const {scan}=await import(process.argv[1]); const start=performance.now(); const report=await scan(process.argv[2]); console.log(JSON.stringify({elapsedMs:performance.now()-start,peakRSSKiB:process.resourceUsage().maxRSS,findings:report.findings.length,operations:report.operations.length,coverage:report.coverage,semanticReasons:[...new Set(report.semanticSkipped.map(s=>s.reason))],jsonBytes:Buffer.byteLength(JSON.stringify(report)),resolved:report.operations.filter(x=>x.algorithm!==null).length}));";
const results = [];
async function measure(name, build, validate) {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-perf-'));
  try {
    await build(root);
    const start = performance.now();
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', child, scanner, root], {
      encoding: 'utf8', timeout: 90000, maxBuffer: 1024 * 1024
    });
    if (result.error) throw result.error;
    assert.equal(result.status, 0, result.stderr);
    const metrics = JSON.parse(result.stdout);
    validate(metrics);
    results.push({ name, ...metrics, childWallMs: performance.now() - start });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

for (const imports of [false, true]) {
  await measure(imports ? '200 files x 30 cross imports' : '200 files x 30 local constants', async root => {
    for (let i = 0; i < 200; i++) {
      let source = "import { createHash } from 'node:crypto';\nexport const K" + i + " = 'sha256';\n";
      for (let j = 1; j <= 30; j++) {
        const target = (i + j * 7) % 200;
        source += imports ? 'import { K' + target + ' as k' + j + " } from './m" + target + ".mjs';\n"
          : 'const k' + j + " = 'sha256';\n";
        source += 'createHash(k' + j + ');\n';
      }
      source += '// pad ' + 'y'.repeat(20000) + '\n';
      await writeFile(join(root, 'm' + i + '.mjs'), source);
    }
  }, metrics => {
    assert.equal(metrics.operations, 6000);
    assert.equal(metrics.resolved, 6000);
    assert.equal(metrics.coverage.truncated, false);
    assert.ok(metrics.coverage.resolver.contextsBuilt <= 400);
    if (imports) assert.ok(metrics.coverage.resolver.literalHits >= 5800);
  });
}

await measure('8 MiB lexical flood', async root => {
  const line = 'MD5 RSA SHA1 Ed25519 AES-GCM ML-KEM\n';
  const source = '// ' + line.repeat(Math.floor((1024 * 1024 - 3) / line.length)).replaceAll('\n', ' //\n');
  const bounded = source.slice(0, 1024 * 1024 - 1).split('\n').map(text => '// ' + text).join('\n').slice(0, 1024 * 1024);
  for (let i = 0; i < 8; i++) await writeFile(join(root, 'f' + i + '.js'), bounded);
}, metrics => {
  assert.equal(metrics.findings, 10000);
  assert.equal(metrics.coverage.truncated, true);
  assert.equal(metrics.operations, 0);
  assert.ok(metrics.jsonBytes < 4 * 1024 * 1024);
});

await measure('R4-04: 2000 small files with two native calls', async root => {
  const source = "import { createHash } from 'node:crypto'; createHash('sha256'); createHash('sha512');";
  for (let index = 0; index < 2000; index++) await writeFile(join(root, 'small' + index + '.mjs'), source);
}, metrics => {
  assert.equal(metrics.coverage.filesRead, 2000);
  assert.equal(metrics.coverage.filesParsed, 2000);
  assert.equal(metrics.operations, 4000);
  assert.equal(metrics.resolved, 4000);
  assert.equal(metrics.coverage.truncated, false);
  assert.deepEqual(metrics.semanticReasons, []);
});

const { publicKey: fixtureKey } = generateKeyPairSync('ed25519');
const pemLiteral = JSON.stringify(fixtureKey.export({ format: 'pem', type: 'spki' }));
const publicKeyFiles = 24;
const importsPerFile = 72;
for (const mode of ['opaque', 'literal', 'malformed']) {
  await measure('public SPKI ' + mode + ' x ' + publicKeyFiles + ' files', async root => {
    const argument = mode === 'opaque' ? 'externalKey' : mode === 'literal' ? pemLiteral :
      JSON.stringify('-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----');
    const source = "import { createPublicKey } from 'node:crypto';\n" +
      ('createPublicKey(' + argument + ');\n').repeat(importsPerFile);
    for (let index = 0; index < publicKeyFiles; index++) {
      await writeFile(join(root, 'key' + index + '.mjs'), source);
    }
  }, metrics => {
    assert.equal(metrics.operations, publicKeyFiles * importsPerFile);
    assert.equal(metrics.resolved, mode === 'literal' ? publicKeyFiles * 64 : 0);
    assert.equal(metrics.coverage.resolver.publicSpkiAttempts, mode === 'opaque' ? 0 : publicKeyFiles * 64);
    assert.equal(metrics.coverage.resolver.publicSpkiContextLimitHits, mode === 'opaque' ? 0 : publicKeyFiles * 8);
    assert.equal(metrics.coverage.resolver.publicSpkiScanLimitHits, 0);
    assert.equal(metrics.coverage.resolver.publicSpkiParserCalls, mode === 'opaque' ? 0 : 1);
    assert.equal(metrics.coverage.resolver.publicSpkiMemoHits, mode === 'opaque' ? 0 : publicKeyFiles * 64 - 1);
    assert.equal(metrics.coverage.truncated, false);
    assert.deepEqual(metrics.semanticReasons, []);
    assert.ok(metrics.jsonBytes < 4 * 1024 * 1024);
  });
}

console.log(JSON.stringify({
  node: process.version, platform: platform(), arch: arch(), cpu: cpus()[0]?.model,
  logicalCpus: cpus().length, totalMemoryBytes: totalmem(), results
}, null, 2));
