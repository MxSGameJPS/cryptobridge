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

test('Bun root trace rejects conflicting identity and unsupported peer context', () => {
  const lock = fixture();
  Object.assign(lock.workspaces[''], { name: 'app', version: '1.0.0' });
  const root = { ...manifest, name: 'app', version: '1.0.0' };
  assert.ok(graph(lock, root).traces.some(item => item.name === 'jose' && item.reachable));
  assert.ok(graph(lock, { ...root, peerDependencies: {}, peerDependenciesMeta: {} }));
  for (const change of [
    { name: 'different-app' }, { version: '2.0.0' }, { name: null }, { version: '' },
    { peerDependencies: { jose: '^5' } }, { peerDependencies: [] }, { peerDependencies: null },
    { peerDependenciesMeta: { jose: { optional: true } } }, { peerDependenciesMeta: 'unknown' }
  ]) assert.equal(graph(lock, { ...root, ...change }), undefined);
  for (const change of [{ name: null }, { version: 1 }, { name: '' }, { version: [] }]) {
    const malformed = structuredClone(lock);
    Object.assign(malformed.workspaces[''], change);
    assert.equal(graph(malformed, root), undefined);
    assert.equal(readBunText(JSON.stringify(malformed), known).packages.length, 2);
  }
});

test('Bun inventory retains package evidence when root identity or peer context precludes traces', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-bun-root-evidence-'));
  try {
    const lock = fixture();
    Object.assign(lock.workspaces[''], { name: 'app', version: '1.0.0' });
    await writeFile(join(root, 'bun.lock'), JSON.stringify(lock));
    const compatible = { ...manifest, name: 'app', version: '1.0.0' };
    await writeFile(join(root, 'package.json'), JSON.stringify(compatible));
    const positive = await inventory(root);
    assert.equal(positive.lockfileGraphs[0].format, 'bun-text-v1');
    assert.ok(positive.lockfileGraphs[0].traces.some(item => item.name === 'jose' && item.reachable));
    for (const change of [{ version: '2.0.0' }, { peerDependencies: { jose: '^5' } }]) {
      await writeFile(join(root, 'package.json'), JSON.stringify({ ...compatible, ...change }));
      const declined = await inventory(root);
      assert.equal(declined.lockfileGraphs, undefined);
      assert.deepEqual(declined.lockfilePackages, positive.lockfilePackages);
      assert.deepEqual(declined.resolved, []);
      assert.equal(declined.graph, null);
      assert.equal(declined.lockfiles[0].status, 'partial');
      assert.ok(declined.warnings.includes('Bun text v1 lockfile package evidence only; dependency graph unavailable'));
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('Bun v1 single-root traces accept only documented config versions without resolving ranges', () => {
  for (const configVersion of [0, 1]) {
    const lock = { ...fixture(), configVersion };
    assert.deepEqual(graph(lock), graph(fixture()));
    lock.packages.helper[2].dependencies.jose = '^5';
    const root = { dependencies: { helper: '1.0.0' } };
    lock.workspaces[''] = root;
    assert.equal(graph(lock, root).traces.find(item => item.name === 'jose').reachable, false);
    lock.workspaces.other = {};
    assert.equal(graph(lock, root), undefined);
  }
  for (const configVersion of [2, -1, 0.5, '0', '1', null, true, {}, []]) {
    const lock = { ...fixture(), configVersion };
    assert.equal(graph(lock), undefined);
    assert.equal(readBunText(JSON.stringify(lock), known).packages.length, 2);
  }
  for (const literal of ['0.0', '1e0', '-0']) {
    const source = JSON.stringify({ ...fixture(), configVersion: 0 }).replace('"configVersion":0', '"configVersion":' + literal);
    assert.equal(bunTraces(readBunText(source, known), manifest, known), undefined);
  }
});

test('Bun v2 cannot enter the v1 trace model', () => {
  const lock = fixture();
  lock.lockfileVersion = 2;
  lock.packages.jose[3] = 'sha512-' + Buffer.alloc(64).toString('base64');
  const parsed = readBunText(JSON.stringify(lock), known);
  assert.ok(parsed.packages.some(item => item.name === 'jose'));
  assert.equal(bunTraces(parsed, manifest, known), undefined);
});
