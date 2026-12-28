import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

const [fixture, manifestFixture] = process.argv.slice(2);
if (!fixture || !manifestFixture) throw new Error('Supply the pinned Yarn Modern v8 lockfile and manifest');
const source = await readFile(fixture);
assert.ok(source.length <= 8 * 1024 * 1024);
const blob = createHash('sha1').update('blob ' + source.length + '\0').update(source).digest('hex');
assert.equal(blob, '6f1407ecf2cd139307aa48d626aa3459511ed432');
const sha256 = createHash('sha256').update(source).digest('hex');
assert.equal(sha256, '38ed16896134c2ae127528285776e10d3c12421988096065bcae677ddc048141');

const upstreamManifest = await readFile(manifestFixture);
assert.ok(upstreamManifest.length <= 1024 * 1024);
const manifestBlob = createHash('sha1').update('blob ' + upstreamManifest.length + '\0').update(upstreamManifest).digest('hex');
assert.equal(manifestBlob, '83f8f7e419a7909c466279865a46ed43d461dbe3');
assert.equal(createHash('sha256').update(upstreamManifest).digest('hex'), '860d52d2c9cfa5fa1d43d646664421eeacf63fa8da2f2d83fdbb5889be899f09');
assert.ok(Object.keys(JSON.parse(upstreamManifest).resolutions).length > 0);

const expected = [
  ['cookie-signature', '1.0.6'],
  ['md5', '2.3.0'],
  ['node-forge', '1.3.1']
];

const root = await mkdtemp(join(tmpdir(), 'cryptobridge-yarn-modern-reference-'));
try {
  await writeFile(join(root, 'package.json'), '{}');
  await writeFile(join(root, 'yarn.lock'), source);
  const result = await inventory(root);
  assert.deepEqual(result.lockfiles, [{ file: 'yarn.lock', status: 'partial' }]);
  const observed = result.lockfilePackages.map(({ name, version }) => [name, version]);
  assert.deepEqual(observed, expected);
  assert.deepEqual(result.resolved, []);
  assert.equal(result.graph, null);
  assert.ok(result.warnings.includes('Yarn Modern v8 lockfile evidence and selector traces only; installed dependency graph unavailable'));
  assert.equal(result.lockfileGraphs[0].format, 'modern-v8');
  assert.ok(result.lockfileGraphs[0].traces.every(item => !item.reachable));
  assert.doesNotMatch(JSON.stringify(result), /https?:\/\/|sha512-/);
  await writeFile(join(root, 'package.json'), upstreamManifest);
  const declined = await inventory(root);
  assert.equal(declined.lockfileGraphs, undefined);
  assert.deepEqual(declined.lockfilePackages.map(({ name, version }) => [name, version]), expected);
  assert.equal(declined.lockfiles[0].status, 'partial');
  assert.equal(declined.graph, null);

  const controlManifest = { dependencies: { selfsigned: '^2.1.1' } };
  await writeFile(join(root, 'package.json'), JSON.stringify(controlManifest));
  const controlled = await inventory(root);
  const graph = controlled.lockfileGraphs[0];
  assert.equal(graph.format, 'modern-v8');
  assert.equal(graph.status, 'partial');
  assert.equal(controlled.graph, null);
  assert.deepEqual(controlled.resolved, []);
  const expectedTraces = [
    { name: 'cookie-signature', version: '1.0.6', path: [], reachable: false },
    { name: 'md5', version: '2.3.0', path: [], reachable: false },
    { name: 'node-forge', version: '1.3.1', path: ['selfsigned@npm:^2.1.1', 'node-forge@npm:^1'], reachable: true }
  ];
  const observedTraces = graph.traces.map(({ name, version, path, reachable }) => ({ name, version, path, reachable }));
  assert.deepEqual(observedTraces, expectedTraces);
  assert.doesNotMatch(JSON.stringify(graph), /https?:\/\/|sha512-|node_modules/);
  console.log(JSON.stringify({
    repository: 'yarnpkg/berry',
    revision: 'a9edb7777f04ba16f51503ef6775325b353b67cc',
    gitBlob: blob,
    sha256,
    bytes: source.length,
    expected,
    observed,
    upstreamManifest: { gitBlob: manifestBlob, bytes: upstreamManifest.length, sha256: createHash('sha256').update(upstreamManifest).digest('hex'), overrideGraphDeclined: true },
    controlledFixture: { manifest: controlManifest, syntheticRoot: true, expectedTraces, observedTraces,
      recordCount: graph.recordCount, edgeCount: graph.edgeCount, unresolvedCount: graph.unresolvedCount, unsupportedCount: graph.unsupportedCount },
    coverage: 'partial'
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
