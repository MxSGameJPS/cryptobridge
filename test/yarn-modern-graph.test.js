import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readYarnModern } from '../packages/inventory/yarn-modern.js';
import { modernTraces } from '../packages/inventory/yarn-modern-graph.js';
import { inventory } from '../packages/inventory/index.js';

const known = new Set(['jose', '@noble/hashes']);
const header = '__metadata:\n  version: 8\n  cacheKey: 10\n\n';
function entry(selectors, name, version, extra = '') {
  return '"' + selectors + '":\n  version: ' + version + '\n  resolution: "' + name + '@npm:' + version + '"\n  languageName: node\n  linkType: hard\n' + extra + '\n';
}
const source = header +
  entry('helper@npm:^1', 'helper', '1.0.0', '  dependencies:\n    jose: "npm:^5"\n    "@noble/hashes": "npm:^1"\n    remote: "https://private.invalid/secret"\n') +
  entry('jose@npm:^5, jose@npm:~5.1', 'jose', '5.1.2', '  dependencies:\n    helper: "npm:^1"\n') +
  entry('jose@npm:^4', 'jose', '4.0.0') +
  entry('@noble/hashes@npm:^1', '@noble/hashes', '1.2.3');

test('Modern traces resolve only literal npm selectors and preserve grouped records', () => {
  const parsed = readYarnModern(source, known);
  const graph = modernTraces(parsed, { dependencies: { helper: '^1' }, devDependencies: { jose: 'npm:^4' } }, known);
  assert.equal(graph.format, 'modern-v8');
  assert.equal(graph.status, 'partial');
  assert.equal(graph.recordCount, 4);
  assert.equal(graph.edgeCount, 5);
  assert.equal(graph.unresolvedCount, 1);
  assert.deepEqual(graph.traces.map(({ descriptor, path, reachable }) => [descriptor, path, reachable]), [
    ['@noble/hashes@npm:^1', ['helper@npm:^1', '@noble/hashes@npm:^1'], true],
    ['jose@npm:^4', ['jose@npm:^4'], true],
    ['jose@npm:^5', ['helper@npm:^1', 'jose@npm:^5'], true]
  ]);
  assert.doesNotMatch(JSON.stringify(graph), /private\.invalid|secret|node_modules/);
  const alias = modernTraces(parsed, { dependencies: { jose: '~5.1' } }, known);
  assert.equal(alias.traces.find(item => item.descriptor === 'jose@npm:^5').reachable, true);
});

test('Modern graph excludes peer, conditional and ambiguous records without losing package evidence', () => {
  for (const extra of [
    '  peerDependencies:\n    peer: "npm:^1"\n',
    '  conditions: os=linux\n',
    '  dependencies:\n    jose: "npm:^5"\n    jose: "npm:^4"\n'
  ]) {
    const parsed = readYarnModern(source + entry('jose@npm:^6', 'jose', '6.0.0', extra), known);
    const graph = modernTraces(parsed, { dependencies: { jose: '^6' } }, known);
    assert.equal(graph.unsupportedCount, 1);
    assert.ok(graph.traces.every(item => !item.reachable));
    assert.ok(parsed.packages.some(item => item.version === '6.0.0'));
  }
  const parsed = readYarnModern(source, known);
  assert.equal(modernTraces(parsed, { resolutions: { jose: '5.1.2' } }, known), undefined);
  const unsupported = modernTraces(parsed, { dependencies: { jose: 'workspace:*' } }, known);
  assert.ok(unsupported.traces.every(item => !item.reachable));
  assert.equal(unsupported.unresolvedCount, 2);
});

test('Modern graph is reported separately from npm placement', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-modern-trace-'));
  try {
    await writeFile(join(root, 'package.json'), JSON.stringify({ dependencies: { helper: '^1' } }));
    await writeFile(join(root, 'yarn.lock'), source);
    const report = await inventory(root);
    assert.equal(report.graph, null);
    assert.deepEqual(report.resolved, []);
    assert.equal(report.lockfileGraphs[0].format, 'modern-v8');
    assert.equal(report.lockfilePackages.length, 3);
    assert.equal(report.lockfiles[0].status, 'partial');
    assert.ok(report.warnings.length);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('Modern root trace declines unsupported workspace and dependency metadata', () => {
  const parsed = readYarnModern(source, known);
  const root = { dependencies: { helper: '^1' } };
  const baseline = modernTraces(parsed, root, known);
  assert.ok(baseline.traces.some(item => item.name === 'jose' && item.reachable));
  assert.deepEqual(modernTraces(parsed, {
    ...root, peerDependencies: {}, peerDependenciesMeta: {}, dependenciesMeta: {}
  }, known), baseline);
  for (const change of [
    { workspaces: ['packages/*'] }, { workspaces: [] }, { workspaces: null },
    { peerDependencies: { jose: '^4' } }, { peerDependencies: [] }, { peerDependencies: null },
    { peerDependenciesMeta: { jose: { optional: true } } }, { peerDependenciesMeta: 'unknown' },
    { dependenciesMeta: { helper: { optional: true } } }, { dependenciesMeta: false }
  ]) assert.equal(modernTraces(parsed, { ...root, ...change }, known), undefined);
});

test('Modern inventory preserves package versions when root metadata precludes traces', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-modern-root-evidence-'));
  try {
    const manifest = { dependencies: { helper: '^1' } };
    await writeFile(join(root, 'yarn.lock'), source);
    await writeFile(join(root, 'package.json'), JSON.stringify(manifest));
    const positive = await inventory(root);
    assert.ok(positive.lockfileGraphs[0].traces.some(item => item.name === 'jose' && item.reachable));
    for (const change of [
      { peerDependencies: { jose: '^4' } },
      { dependenciesMeta: { helper: { optional: true } } },
      { workspaces: ['packages/*'] }
    ]) {
      await writeFile(join(root, 'package.json'), JSON.stringify({ ...manifest, ...change }));
      const declined = await inventory(root);
      assert.equal(declined.lockfileGraphs, undefined);
      assert.deepEqual(declined.lockfilePackages, positive.lockfilePackages);
      assert.equal(declined.graph, null);
      assert.deepEqual(declined.resolved, []);
      assert.equal(declined.lockfiles[0].status, 'partial');
      assert.ok(declined.warnings.includes('Yarn Modern v8 lockfile package evidence only; dependency graph unavailable'));
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('Modern dependency metadata does not produce unconditional selector reachability', () => {
  const root = { dependencies: { jose: '^7' } };
  const plain = entry('jose@npm:^7', 'jose', '7.0.0');
  for (const metadata of [
    '  dependenciesMeta:\n    helper:\n      optional: true\n',
    '  dependenciesMeta: null\n',
    '  dependenciesMeta: []\n',
    '  dependenciesMeta:\n'
  ]) {
    const parsed = readYarnModern(header + entry('jose@npm:^7', 'jose', '7.0.0', metadata), known);
    const graph = modernTraces(parsed, root, known);
    assert.equal(graph.unsupportedCount, 1);
    assert.deepEqual(graph.traces, []);
    assert.deepEqual(parsed.packages.map(({ name, version }) => [name, version]), [['jose', '7.0.0']]);
  }
  for (const extra of ['', '  dependenciesMeta: {}\n']) {
    const parsed = readYarnModern(header + (extra ? entry('jose@npm:^7', 'jose', '7.0.0', extra) : plain), known);
    assert.ok(modernTraces(parsed, root, known).traces[0].reachable);
  }
});
