import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { createReportExecutor } from '../packages/agents/executor.js';

const script = fileURLToPath(import.meta.url);
const source = "import { createHash } from 'node:crypto'; createHash('sha256');\n";
const cases = Object.freeze({
  small: { files: 1, make: () => source },
  modules: { files: 32, make: () => source + 'export const value = 1;\n' },
  sourceBytes: { files: 8, make: () => source + '/*' + 'x'.repeat(240 * 1024) + '*/\n' },
  denseSyntax: { files: 4, make: () => source + Array.from({ length: 1200 },
    (_, i) => 'export const value' + i + ' = ' + i + ';\n').join('') }
});

async function probe(name) {
  const fixture = cases[name];
  const root = await mkdtemp(join(tmpdir(), 'cb-scan-resources-'));
  try {
    await mkdir(join(root, 'project'));
    await writeFile(join(root, 'report.json'), '{}');
    const code = fixture.make();
    for (let i = 0; i < fixture.files; i++) {
      await writeFile(join(root, 'project', 'module-' + i + '.ts'), code);
    }
    const executor = await createReportExecutor(root, {
      reports: [{ id: 'r', path: 'report.json' }],
      projects: [{ id: 'p', path: 'project' }]
    });
    const baselineRssBytes = process.memoryUsage.rss();
    const started = performance.now();
    const result = await executor.scanProject('p');
    const elapsedMs = performance.now() - started;
    return { name, fixtureFiles: fixture.files, fixtureBytes: Buffer.byteLength(code) * fixture.files,
      baselineRssBytes, processPeakRssBytes: process.resourceUsage().maxRSS * 1024,
      elapsedMs, responseBytes: Buffer.byteLength(JSON.stringify(result)), result };
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

if (process.argv.length === 4 && process.argv[2] === '--case' && Object.hasOwn(cases, process.argv[3])) {
  console.log(JSON.stringify(await probe(process.argv[3])));
} else if (process.argv.length === 2) {
  const results = [];
  for (const name of Object.keys(cases)) {
    const child = spawnSync(process.execPath, [script, '--case', name], {
      encoding: 'utf8', timeout: 40000, maxBuffer: 16384, env: { ...process.env, NODE_OPTIONS: '' }
    });
    if (child.error || child.status !== 0) {
      results.push({ name, status: 'process-failure' });
      continue;
    }
    try {
      results.push(JSON.parse(child.stdout));
    } catch {
      results.push({ name, status: 'invalid-output' });
    }
  }
  console.log(JSON.stringify({ schemaVersion: '1.0', node: process.version,
    platform: process.platform, arch: process.arch,
    memoryMetric: 'fresh-process peak RSS including worker, startup and fixture setup',
    limits: { oldGenerationMiB: 128, youngGenerationMiB: 16, stackMiB: 4, deadlineMs: 15000 },
    results }, null, 2));
  for (const row of results) {
    assert.ok(row.result, row.name + ': subprocess did not return a result');
    assert.equal(row.result.status, 'available', row.name + ': scan unavailable');
    assert.equal(row.result.coverage.filesRead, row.fixtureFiles, row.name + ': incomplete file reads');
    assert.equal(row.result.coverage.filesParsed, row.fixtureFiles, row.name + ': incomplete parsing');
    assert.equal(row.result.coverage.analysisIncomplete, false, row.name + ': incomplete analysis');
    assert.equal(row.result.counts.staticOperations, row.fixtureFiles, row.name + ': missing static evidence');
    assert.equal(row.result.outcome, 'inconclusive');
    assert.ok(row.responseBytes <= 4096);
    assert.ok(row.processPeakRssBytes > 0 && row.elapsedMs >= 0);
  }
} else {
  throw new Error('Invalid resource probe arguments');
}
