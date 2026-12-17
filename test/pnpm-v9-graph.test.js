import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pnpmTraces } from '../packages/inventory/pnpm-v9-graph.js';
import { inventory } from '../packages/inventory/index.js';

const known = new Set(['jose', '@noble/ciphers']);
const manifest = { dependencies: { helper: '^1' }, devDependencies: { jose: '^4' } };
const source = [
  "lockfileVersion: '9.0'",
  'importers:',
  '  .:',
  '    dependencies:',
  '      helper:',
  '        specifier: ^1',
  '        version: 1.0.0',
  '    devDependencies:',
  '      jose:',
  '        specifier: ^4',
  '        version: 4.0.0',
  '  packages/other:',
  '    dependencies:',
  '      jose:',
  '        specifier: ^9',
  '        version: 9.0.0',
  'packages:',
  '  helper@1.0.0: {}',
  '  jose@4.0.0: {}',
  '  jose@5.1.2: {}',
  '  jose@9.0.0: {}',
  "  '@noble/ciphers@2.4.0': {}",
  '  peer-helper@1.0.0:',
  '    peerDependencies:',
  '      jose: ^5',
  'snapshots:',
  '  helper@1.0.0:',
  '    dependencies:',
  '      jose: 5.1.2',
  '      missing: 1.0.0',
  '    optionalDependencies:',
  "      '@noble/ciphers': 2.4.0",
  '  jose@4.0.0: {}',
  '  jose@5.1.2:',
  '    dependencies:',
  '      helper: 1.0.0',
  '  jose@9.0.0: {}',
  "  '@noble/ciphers@2.4.0': {}",
  '  peer-helper@1.0.0(jose@5.1.2): {}'
].join('\n');

test('pnpm traces require matching importer specifiers and plain snapshot identities', () => {
  const graph = pnpmTraces(source, manifest, known);
  assert.equal(graph.format, 'pnpm-v9');
  assert.equal(graph.file, 'pnpm-lock.yaml');
  assert.equal(graph.status, 'partial');
  assert.equal(graph.recordCount, 5);
  assert.equal(graph.edgeCount, 5);
  assert.equal(graph.unresolvedCount, 1);
  assert.equal(graph.unsupportedCount, 1);
  assert.deepEqual(graph.traces.map(({ descriptor, path, reachable }) => [descriptor, path, reachable]), [
    ['@noble/ciphers@2.4.0', ['helper@1.0.0', '@noble/ciphers@2.4.0'], true],
    ['jose@4.0.0', ['jose@4.0.0'], true],
    ['jose@5.1.2', ['helper@1.0.0', 'jose@5.1.2'], true],
    ['jose@9.0.0', [], false]
  ]);
  const mismatch = pnpmTraces(source, { dependencies: { helper: '^2' } }, known);
  assert.ok(mismatch.traces.every(item => !item.reachable));
  assert.equal(mismatch.unresolvedCount, 2);
});

test('pnpm graph declines overrides and ambiguous importer fields and excludes ambiguous snapshots', () => {
  assert.equal(pnpmTraces(source, { ...manifest, pnpm: { overrides: {} } }, known), undefined);
  for (const key of ['overrides', 'patchedDependencies', 'packageExtensionsChecksum', 'pnpmfileChecksum']) {
    assert.equal(pnpmTraces(source + '\n' + key + ': {}', manifest, known), undefined);
  }
  assert.equal(pnpmTraces(source.replace('specifier: ^1', 'specifier: ^1\n        specifier: ^2'), manifest, known), undefined);
  const duplicate = pnpmTraces(source.replace('      jose: 5.1.2', '      jose: 5.1.2\n      jose: 4.0.0'), manifest, known);
  assert.equal(duplicate.unsupportedCount, 2);
  assert.equal(duplicate.traces.find(item => item.descriptor === 'jose@5.1.2').reachable, false);
  const missing = pnpmTraces(source.replace('  jose@5.1.2: {}', '  unrelated@5.1.2: {}'), manifest, known);
  assert.ok(!missing.traces.some(item => item.descriptor === 'jose@5.1.2'));
});

test('pnpm inventory keeps snapshot evidence apart from installed placement and other lockfiles', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-pnpm-traces-'));
  try {
    await writeFile(join(root, 'package.json'), JSON.stringify(manifest));
    await writeFile(join(root, 'pnpm-lock.yaml'), source);
    await writeFile(join(root, 'yarn.lock'), '# yarn lockfile v1\n\njose@^4:\n  version "4.0.0"\n');
    const report = await inventory(root);
    assert.equal(report.graph, null);
    assert.deepEqual(report.resolved, []);
    assert.deepEqual(report.lockfileGraphs.map(item => item.format), ['classic-v1', 'pnpm-v9']);
    assert.ok(report.lockfiles.every(item => item.status === 'partial'));
    assert.equal(report.lockfilePackages.filter(item => item.file === 'pnpm-lock.yaml').length, 4);
    await writeFile(join(root, 'package.json'), JSON.stringify({ ...manifest, pnpm: { overrides: {} } }));
    const declined = await inventory(root);
    assert.deepEqual(declined.lockfileGraphs.map(item => item.format), ['classic-v1']);
    assert.equal(declined.lockfilePackages.filter(item => item.file === 'pnpm-lock.yaml').length, 4);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('pnpm root protocols and quoted peer metadata do not create definite traces', () => {
  for (const specifier of ['workspace:*', 'catalog:', 'npm:other@1.0.0', 'file:../helper', 'latest']) {
    const graph = pnpmTraces(source.replace('specifier: ^1', 'specifier: "' + specifier + '"'),
      { dependencies: { helper: specifier } }, known);
    assert.ok(graph.traces.every(trace => !trace.reachable), specifier);
  }
  const peer = pnpmTraces(source.replace('  helper@1.0.0: {}',
    '  helper@1.0.0:\n    "peerDependencies":\n      jose: ^5'), manifest, known);
  assert.equal(peer.traces.find(item => item.descriptor === 'jose@5.1.2').reachable, false);
  assert.equal(peer.unsupportedCount, 2);
});
