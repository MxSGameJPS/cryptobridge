import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { copy } from '../content/copy.js';
import { release, capture, fixture, recognition } from '../content/evidence.js';

assert.deepEqual(Object.keys(copy), ['en', 'pt-br', 'es']);
function shape(value) {
  if (Array.isArray(value)) return value.map(shape);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, shape(item)]));
  assert.equal(typeof value, 'string');
  assert.ok(value.trim());
  return 'text';
}
for (const value of Object.values(copy)) assert.deepEqual(shape(value), shape(copy.en));
assert.equal(await readFile(new URL('../public/examples/demo.mjs.txt', import.meta.url), 'utf8'), fixture);
assert.deepEqual(capture.operations.map(item => [item.algorithm, item.status]), [['SHA-256','verify-context'],['MD5','review']]);
assert.equal(capture.cbom.coverage, 'incomplete or unknown');
assert.equal(capture.migration.approvalRequired, true);
assert.equal(release.packages[1].dependencies, 0);
assert.ok(release.packages.every(item => /^[a-f0-9]{64}$/.test(item.sha256)));
console.log('Three complete locale structures, fixture equality, captured evidence and release identities: PASS');

const hosting = JSON.parse(await readFile(new URL('../vercel.json', import.meta.url), 'utf8'));
assert.equal(hosting.framework, null);
assert.equal(hosting.outputDirectory, 'out');
assert.equal(hosting.buildCommand, 'npm run build && node scripts/check-static-budget.mjs');
assert.equal(hosting.git.deploymentEnabled, false);
const hosted = JSON.parse(await readFile(new URL('../evidence/hosted-validation-2026-12-14.json', import.meta.url), 'utf8'));
assert.equal(hosted.kind, 'maintainer-reported-hosted-validation');
assert.equal(hosted.results.length, 17);
assert.equal(new Set(hosted.results.map(item => item.path)).size, 17);
assert.equal(hosted.passed, hosted.results.filter(item => item.status === 'PASS').length);
assert.equal(hosted.failed, hosted.results.filter(item => item.status === 'FAIL').length);
assert.equal(hosted.total, hosted.passed + hosted.failed);
assert.ok(hosted.results.every(item => Number.isSafeInteger(item.bytes) && item.bytes > 0));
assert.equal(hosted.results.find(item => item.path === '/playground/worker.mjs').bytes, 13875);
console.log('Static hosting configuration, manual deployment gate and historical evidence consistency: PASS');

assert.deepEqual(recognition, { label: 'OpenSSF Baseline 2', url: 'https://www.bestpractices.dev/en/projects/18199', date: '2026-12-17' });
for (const t of Object.values(copy)) {
  assert.ok(t.recognitionAction.trim());
  assert.ok(t.recognitionNote.includes('Baseline 2') && t.recognitionNote.includes('Baseline 3'));
}
