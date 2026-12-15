import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const preload = fileURLToPath(new URL('./private-build.mjs', import.meta.url));
const prefix = 'node --import ./scripts/private-build.mjs ./node_modules/next/dist/bin/next ';

test('Next.js entry commands preload the opt-out and use the pinned major', async () => {
  const manifest = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  const lock = JSON.parse(await readFile(new URL('../package-lock.json', import.meta.url), 'utf8'));
  assert.equal(manifest.engines.node, '24.x');
  assert.equal(lock.packages[''].engines.node, manifest.engines.node);
  for (const command of ['dev', 'build', 'start']) {
    const invocations = manifest.scripts[command].split(' && ');
    assert.equal(invocations.filter(value => value.includes('next/dist/bin/next')).length, 1);
    assert.ok(invocations.includes(prefix + command));
  }
});

test('preload disables telemetry even when inherited opt-out is absent or zero', () => {
  for (const value of [undefined, '0', '1']) {
    const env = { ...process.env };
    delete env.NEXT_TELEMETRY_DISABLED;
    if (value !== undefined) env.NEXT_TELEMETRY_DISABLED = value;
    const run = spawnSync(process.execPath, ['--import', preload, '-e', 'process.stdout.write(process.env.NEXT_TELEMETRY_DISABLED ?? "")'], { env, encoding: 'utf8', timeout: 5000 });
    assert.ifError(run.error);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.stdout, '1');
  }
});
