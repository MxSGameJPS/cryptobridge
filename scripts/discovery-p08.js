import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir, cpus, totalmem, release } from 'node:os';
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
  function measure(options, directory = root) {
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', child, scanner, directory, JSON.stringify(options)], {
      encoding: 'utf8', timeout: 150000, maxBuffer: 1024 * 1024
    });
    if (result.error) throw result.error;
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  }
  const options = { baseline: {}, expanded: { maxOperations: 48000, maxDurationMs: 120000 } };
  const order = ['baseline', 'expanded', 'expanded', 'baseline', 'baseline', 'expanded'];
  const samples = { baseline: [], expanded: [] };
  function checkBaseline(sample) {
    assert.equal(sample.operations, 10000);
    assert.equal(sample.resolved, 10000);
    assert.equal(sample.coverage.truncated, true);
    assert.ok(sample.semanticReasons.includes('operation-limit'));
  }
  function checkExpanded(sample) {
    assert.equal(sample.operations, 48000);
    assert.equal(sample.resolved, 48000);
    assert.equal(sample.coverage.filesRead, 800);
    assert.equal(sample.coverage.filesParsed, 800);
    assert.equal(sample.coverage.truncated, false);
    assert.equal(sample.skipped + sample.semanticSkipped + sample.lexicalSkipped, 0);
  }
  function range(values) {
    const sorted = [...values].sort((a, b) => a - b);
    return { min: sorted[0], median: sorted[1], max: sorted[2] };
  }
  for (const profile of order) {
    const sample = measure(options[profile]);
    (profile === 'baseline' ? checkBaseline : checkExpanded)(sample);
    samples[profile].push(sample);
  }
  const digest = hash.digest('hex');
  assert.equal(fixtureBytes, 28468290);
  assert.equal(digest, '2bb360073694599588f8c4c2a4417094661bcb1c91aa81e9929cd7366f8bb3f1');
  const summary = Object.fromEntries(Object.entries(samples).map(([profile, runs]) => [profile, {
    elapsedMs: range(runs.map(run => run.elapsedMs)),
    peakRSSKiB: range(runs.map(run => run.peakRSSKiB))
  }]));

  const p02Root = join(root, 'p02');
  await mkdir(p02Root);
  let source = "import { createHash } from 'node:crypto';\\n";
  let calls = 0;
  while (source.length < 1000000) {
    source += `const v${calls} = 'sha256'; createHash(v${calls});\\n`;
    calls++;
  }
  await writeFile(join(p02Root, 'big.mjs'), source);
  const p02 = {
    fixture: { files: 1, calls, bytes: Buffer.byteLength(source),
      sha256: createHash('sha256').update(source).digest('hex') },
    baseline: measure({}, p02Root),
    expanded: measure({ maxOperations: 50000, maxDurationMs: 120000 }, p02Root)
  };
  for (const sample of [p02.baseline, p02.expanded]) {
    assert.equal(sample.operations, 2000);
    assert.equal(sample.resolved, 2000);
    assert.equal(sample.coverage.filesRead, 1);
    assert.equal(sample.coverage.filesParsed, 0);
    assert.equal(sample.coverage.truncated, true);
    assert.deepEqual(sample.semanticReasons, ['operation-limit']);
  }

  console.log(JSON.stringify({ node: process.version, platform: process.platform, arch: process.arch,
    kernel: release(), cpu: cpus()[0]?.model, logicalCpus: cpus().length, totalMemoryBytes: totalmem(),
    fixture: { files: 800, importsPerFile: 60, bytes: fixtureBytes, sha256: digest },
    baseline: samples.baseline[0], expanded: samples.expanded[0], order, samples, summary, p02 }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
