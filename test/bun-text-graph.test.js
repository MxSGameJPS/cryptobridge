import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readBunText } from '../packages/inventory/bun-text.js';
import { bunTraces } from '../packages/inventory/bun-text-graph.js';
import { inventory } from '../packages/inventory/index.js';

const known = new Set(['jose', '@noble/hashes']);
const manifest = { dependencies: { helper: '1.0.0' }, devDependencies: { jose: '5.1.2' } };
const tuple = (name, version, info = {}) => [name + '@' + version, '', info, 'sha512-fixture'];
const fixture = () => ({
  lockfileVersion: 1,
  workspaces: { '': manifest },
  packages: {
    helper: tuple('helper', '1.0.0', { dependencies: { jose: '5.1.2', missing: '1.0.0' }, optionalDependencies: { '@noble/hashes': '1.2.3' } }),
    jose: tuple('jose', '5.1.2', { dependencies: { helper: '1.0.0' } }),
    '@noble/hashes': tuple('@noble/hashes', '1.2.3')
  }
});
const graph = (lock, root = manifest) => bunTraces(readBunText(JSON.stringify(lock), known), root, known);

test('Bun flat exact-version traces match root workspace and terminate cycles', () => {
  const result = graph(fixture());
  assert.equal(result.file, 'bun.lock');
  assert.equal(result.format, 'bun-text-v1');
  assert.equal(result.status, 'partial');
  assert.equal(result.recordCount, 3);
  assert.equal(result.edgeCount, 5);
  assert.equal(result.unresolvedCount, 1);
  assert.deepEqual(result.traces.map(({ descriptor, path, reachable }) => [descriptor, path, reachable]), [
    ['@noble/hashes', ['helper', '@noble/hashes'], true],
    ['jose', ['jose'], true]
  ]);
});

test('Bun refuses unsupported root configuration and mismatched workspace declarations', () => {
  assert.equal(graph(fixture(), { dependencies: { helper: '2.0.0' } }), undefined);
  for (const key of ['overrides', 'resolutions', 'patchedDependencies', 'catalog', 'workspaces', 'installConfig']) {
    assert.equal(graph(fixture(), { ...manifest, [key]: {} }), undefined);
  }
  const overridden = fixture();
  overridden.overrides = {};
  assert.equal(graph(overridden), undefined);
  const multiple = fixture();
  multiple.workspaces.other = {};
  assert.equal(graph(multiple), undefined);
});

test('Bun excludes nested ambiguity, peers and unsupported ranges without losing package evidence', () => {
  const lock = fixture();
  lock.packages['helper/jose'] = tuple('jose', '4.0.0');
  lock.packages['@noble/hashes'][2].peerDependencies = { jose: '^5' };
  const parsed = readBunText(JSON.stringify(lock), known);
  const result = bunTraces(parsed, manifest, known);
  assert.equal(result.unsupportedCount, 3);
  assert.deepEqual(result.traces, []);
  assert.equal(parsed.packages.length, 3);
  const range = fixture();
  range.packages.helper[2].dependencies.jose = '^5';
  const root = { dependencies: { helper: '1.0.0' } };
  range.workspaces[''] = root;
  assert.equal(graph(range, root).traces.find(item => item.name === 'jose').reachable, false);
  const malformed = fixture();
  malformed.packages['helper/jose'] = [];
  assert.ok(!graph(malformed).traces.some(item => item.name === 'jose'));
});

test('Bun trace evidence remains partial and separate from npm placement', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-bun-graph-'));
  try {
    await writeFile(join(root, 'package.json'), JSON.stringify(manifest));
    await writeFile(join(root, 'bun.lock'), JSON.stringify(fixture()));
    const report = await inventory(root);
    assert.equal(report.graph, null);
    assert.deepEqual(report.resolved, []);
    assert.equal(report.lockfileGraphs[0].format, 'bun-text-v1');
    assert.equal(report.lockfiles[0].status, 'partial');
    assert.equal(report.lockfilePackages.length, 2);
    assert.ok(report.warnings.includes('Bun text v1 lockfile evidence and flat exact-version traces only; installed dependency graph unavailable'));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
