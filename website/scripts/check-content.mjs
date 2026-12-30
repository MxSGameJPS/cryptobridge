import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { copy } from '../content/copy.js';
import { release, historicalRelease011, capture, fixture, recognition } from '../content/evidence.js';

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
assert.deepEqual(release.packages.map(item => [item.name, item.version]), [['cryptobridge-research','0.1.7'],['cryptobridge-runtime-research','0.1.0']]);
assert.equal(release.source, '3185b3a06b756ec4994e5f38118cb1de6a105d21');
assert.equal(release.packages[0].sha256, '67bc6bb5ac6a10d3b3e20463b50b65a58b4a5f4f39a6da8406a0f61d4e070988');
assert.equal(release.packages[0].integrity, 'sha512-4HU4LbmILKP9Nxsvdft0BmYPZXZC0jfpm0XohOEpPvMr8Kt9asonfL8w+J0ZCxF6AvzZkVYVMBfjSC8kKaShEw==');
assert.equal(release.launcher, 'cryptobridge');
assert.equal(historicalRelease011.version, '0.1.1');
assert.deepEqual(release.packages[1], historicalRelease011.packages[1]);
assert.equal(capture.scannerVersion, '0.1.0');
assert.equal(capture.archiveSha256, '10dcc13c5333e20231c51746f19952c7ffd350fb8be26089a2785407ec0ce380');
const demo = await readFile(new URL('../components/DemoPanel.jsx', import.meta.url), 'utf8');
assert.ok(demo.includes('release.packages[0].version'));
assert.ok(!demo.includes('cryptobridge-research@0.1.0'));
for (const t of Object.values(copy)) {
  assert.ok(t.status.includes('v0.1.7'));
  assert.ok(t.metrics.some(([count, label]) => count === '17/17' && label.includes('#2266')));
  assert.ok(t.demoIntro.includes('0.1.0') && t.demoIntro.includes('0.1.7'));
}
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

assert.deepEqual(recognition, { label: 'OpenSSF Baseline 3', url: 'https://www.bestpractices.dev/en/projects/18199/baseline-3', passingLabel: 'OpenSSF Passing', passingUrl: 'https://www.bestpractices.dev/en/projects/18199/passing', silverUrl: 'https://www.bestpractices.dev/en/projects/18199/silver', verified: '2026-12-19' });
for (const t of Object.values(copy)) {
  assert.ok(t.recognitionAction.trim());
  assert.ok(t.recognitionNote.includes('Baseline 3') && t.recognitionNote.includes('Passing') && t.recognitionNote.includes('100%'));
  assert.ok(t.recognitionNote.includes('Silver') && t.silverLabel.includes('Silver'));
  assert.doesNotMatch(t.silverLabel, /\d+%|✓/);
  assert.ok(t.silverAction.trim());
  assert.ok(t.contribute.includes('AppSec') && t.contribute.includes('Saulo Pavanello'));
}
