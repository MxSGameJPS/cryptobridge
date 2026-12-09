import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir, cpus, totalmem } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';

const scanner = new URL('../packages/scanner/index.js', import.meta.url).href;
const child = `
const { scan } = await import(process.argv[1]);
const start = performance.now();
const report = await scan(process.argv[2], JSON.parse(process.argv[3]));
const elapsedMs = performance.now() - start;
const peakRSSKiB = process.resourceUsage().maxRSS;
console.log(JSON.stringify({
  elapsedMs, peakRSSKiB, coverage: report.coverage,
  operations: report.operations.length,
  resolved: report.operations.filter(item => item.algorithm === 'SHA-256').length,
  findings: report.findings.length, skipped: report.skipped.length,
  semanticSkipped: report.semanticSkipped.length, lexicalSkipped: report.lexicalSkipped.length,
  semanticReasons: [...new Set(report.semanticSkipped.map(item => item.reason))]
}));
`;
const root = await mkdtemp(join(tmpdir(), 'cryptobridge-p08-'));
try {
  const hash = createHash('sha256');
  let fixtureBytes = 0;
  for (let i = 0; i < 800; i++) {
    let source = "import { createHash } from 'node:crypto';\n" + `export const K${i} = 'sha256';\n`;
    for (let j = 1; j <= 60; j++) {
      const target = (i + j * 13) % 800;
      source += `import { K${target} as k${j} } from './m${target}.mjs';\ncreateHash(k${j});\n`;
    }
    source += '// pad ' + 'y'.repeat(32000) + '\n';
    const file = 'm' + i + '.mjs';
    hash.update(file).update('\0').update(source).update('\0');
    fixtureBytes += Buffer.byteLength(source);
    await writeFile(join(root, file), source);
  }
  function measure(options) {
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', child, scanner, root, JSON.stringify(options)], {
      encoding: 'utf8', timeout: 150000, maxBuffer: 1024 * 1024
    });
    if (result.error) throw result.error;
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  }
  const baseline = measure({});
  const expanded = measure({ maxOperations: 48000, maxDurationMs: 120000 });
  console.log(JSON.stringify({ node: process.version, platform: process.platform, arch: process.arch,
    cpu: cpus()[0]?.model, logicalCpus: cpus().length, totalMemoryBytes: totalmem(),
    fixture: { files: 800, importsPerFile: 60, bytes: fixtureBytes, sha256: hash.digest('hex') },
    baseline, expanded }, null, 2));
  assert.equal(baseline.operations, 10000);
  assert.equal(baseline.coverage.truncated, true);
  assert.ok(baseline.semanticReasons.includes('operation-limit'));
  assert.equal(expanded.operations, 48000);
  assert.equal(expanded.resolved, 48000);
  assert.equal(expanded.coverage.filesRead, 800);
  assert.equal(expanded.coverage.filesParsed, 800);
  assert.equal(expanded.coverage.truncated, false);
  assert.equal(expanded.skipped + expanded.semanticSkipped + expanded.lexicalSkipped, 0);
} finally {
  await rm(root, { recursive: true, force: true });
}
