import { spawnSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { cpus } from 'node:os';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const probe = String.raw`
const before = process.memoryUsage();
const start = performance.now();
if (process.argv[1] !== 'baseline') await import(process.argv[1]);
const importMs = performance.now() - start;
const after = process.memoryUsage();
console.log(JSON.stringify({
  importMs, rssBytes: after.rss, heapUsedBytes: after.heapUsed,
  rssDeltaBytes: after.rss - before.rss, heapDeltaBytes: after.heapUsed - before.heapUsed
}));
`;

function summarize(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return { min: sorted[0], median: sorted[Math.floor(sorted.length / 2)],
    p95: sorted[Math.ceil(sorted.length * 0.95) - 1], max: sorted.at(-1) };
}

export function measureImports({ full, runtime, samples = 15 }) {
  if (!Number.isInteger(samples) || samples < 3 || samples > 101 || samples % 2 === 0) {
    throw new Error('Samples must be an odd integer from 3 to 101');
  }
  const targets = [
    { id: 'baseline', cwd: full, specifier: 'baseline' },
    { id: 'full-root', cwd: full, specifier: 'cryptobridge-research' },
    { id: 'full-bridge', cwd: full, specifier: 'cryptobridge-research/bridge' },
    { id: 'runtime-root', cwd: runtime, specifier: 'cryptobridge-runtime-research' }
  ].map(target => ({ ...target, observations: [] }));
  for (let round = 0; round < samples; round++) {
    for (let step = 0; step < targets.length; step++) {
      const target = targets[(round + step) % targets.length];
      const start = performance.now();
      const child = spawnSync(process.execPath, ['--input-type=module', '-e', probe, target.specifier], {
        cwd: resolve(target.cwd), encoding: 'utf8', timeout: 15000, maxBuffer: 1024 * 1024,
        env: { ...process.env, NODE_OPTIONS: '', NODE_PATH: '' }
      });
      const processMs = performance.now() - start;
      if (child.error || child.status !== 0) throw new Error('Import probe failed for ' + target.id + ': ' + (child.error?.message ?? child.stderr));
      const observation = { ...JSON.parse(child.stdout), processMs };
      if (Object.values(observation).some(value => !Number.isFinite(value))) throw new Error('Invalid probe observation');
      target.observations.push(observation);
    }
  }
  return {
    schemaVersion: '1.0', samples, runtime: process.version, openssl: process.versions.openssl,
    platform: process.platform, arch: process.arch, cpu: cpus()[0]?.model ?? 'unknown',
    results: targets.map(({ id, observations }) => ({
      id, observations,
      summary: Object.fromEntries(Object.keys(observations[0]).map(key => [key, summarize(observations.map(item => item[key]))]))
    }))
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [full, runtime, samples = '15'] = process.argv.slice(2);
  if (!full || !runtime) throw new Error('Usage: import-footprint.js <full-consumer> <runtime-consumer> [samples]');
  console.log(JSON.stringify(measureImports({ full, runtime, samples: Number(samples) }), null, 2));
}
