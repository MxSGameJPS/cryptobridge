import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir, cpus, totalmem } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';

const [control, reviewed, candidate, revision] = process.argv.slice(2);
assert.ok(control && reviewed && candidate && /^[a-f0-9]{40}$/.test(revision ?? ''));
const revisions = [
  { role: 'r3-control', revision: '5a625ccd1341a11fe2834c8159f975869f606c62', directory: control },
  { role: 'r4-reviewed', revision: '3dfc9fa032ca8dea85ba1b19a3be3ae691bcace7', directory: reviewed },
  { role: 'r4-candidate', revision, directory: candidate }
];

const child = `
const { scan } = await import(process.argv[1]);
const start = performance.now();
const result = await scan(process.argv[2]);
const scanMs = performance.now() - start;
const algorithms = Object.create(null);
for (const op of result.operations) algorithms[op.algorithm] = (algorithms[op.algorithm] ?? 0) + 1;
console.log(JSON.stringify({ scanMs, peakRSSKiB: process.resourceUsage().maxRSS,
  algorithms, operations: result.operations.length, findings: result.findings.length,
  filesRead: result.coverage.filesRead, filesParsed: result.coverage.filesParsed,
  truncated: result.coverage.truncated, skipped: result.skipped.length,
  semanticSkips: result.semanticSkipped.length, lexicalSkips: result.lexicalSkipped.length }));
`;

const root = await mkdtemp(join(tmpdir(), 'cryptobridge-p01-comparison-'));
const samples = revisions.map(item => ({ role: item.role, revision: item.revision, measurements: [] }));

function measure(item) {
  const url = pathToFileURL(resolve(item.directory, 'packages/scanner/index.js')).href;
  const start = performance.now();
  const run = spawnSync(process.execPath, ['--input-type=module', '-e', child, url, root], {
    encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024
  });
  const childWallMs = performance.now() - start;
  assert.ifError(run.error);
  assert.equal(run.status, 0, run.stderr);
  const result = JSON.parse(run.stdout);
  assert.equal(result.filesRead, 2000);
  assert.equal(result.filesParsed, 2000);
  assert.equal(result.findings, 4000);
  assert.equal(result.operations, 4000);
  assert.equal(result.algorithms['SHA-256'], 2000);
  assert.equal(result.algorithms.MD5, 2000);
  assert.equal(Object.keys(result.algorithms).length, 2);
  assert.equal(result.truncated, false);
  assert.equal(result.skipped + result.semanticSkips + result.lexicalSkips, 0);
  return { ...result, childWallMs };
}

const median = values => {
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
};

try {
  // EN: Preserve the original P-01 source fixture and rotate order to reduce run-order bias.
  // ES: Conservar la fixture original P-01 y rotar el orden para reducir el sesgo de ejecución.
  // PT: Preservar a fixture original P-01 e alternar a ordem para reduzir o viés de execução.
  for (let i = 0; i < 2000; i++) {
    const source = "import { createHash } from 'node:crypto';\n" +
      "const A" + i + " = 'sha256';\n" +
      "export const h" + i + " = () => createHash(A" + i + ");\n" +
      "createHash('md5');\n";
    await writeFile(join(root, 'f' + i + '.mjs'), source);
  }
  for (const item of revisions) measure(item);
  for (let round = 0; round < 6; round++) {
    for (let offset = 0; offset < revisions.length; offset++) {
      const index = (round + offset) % revisions.length;
      samples[index].measurements.push(measure(revisions[index]));
    }
  }
  for (const sample of samples) {
    sample.medianScanMs = median(sample.measurements.map(item => item.scanMs));
    sample.medianChildWallMs = median(sample.measurements.map(item => item.childWallMs));
    sample.medianPeakRSSKiB = median(sample.measurements.map(item => item.peakRSSKiB));
  }
  const change = baseline => 100 * (samples[2].medianScanMs / baseline.medianScanMs - 1);
  console.log(JSON.stringify({ scenario: 'P-01 original, 2000 files',
    node: process.version, platform: process.platform, arch: process.arch, cpu: cpus()[0]?.model,
    logicalCpus: cpus().length, totalMemoryBytes: totalmem(), repetitions: 6, warmupsPerRevision: 1,
    changePercentVsR3: change(samples[0]), changePercentVsR4: change(samples[1]), samples }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
