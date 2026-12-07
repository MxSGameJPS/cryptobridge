import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inventory } from '../packages/inventory/index.js';
import { readYarnClassic } from '../packages/inventory/yarn-classic.js';
import { classicTraces } from '../packages/inventory/yarn-classic-graph.js';

const known = new Set(['jose', '@noble/hashes']);
const header = '# yarn lockfile v1\n\n';
const source = header + [
  'app-helper@^1:',
  '  version "1.0.0"',
  '  dependencies:',
  '    jose "^5"',
  '    missing "^1"',
  '    remote "https://private.invalid/secret"',
  '  optionalDependencies:',
  '    "@noble/hashes" "^1"',
  '',
  'jose@^5, jose@~5.1:',
  '  version "5.1.2"',
  '  dependencies:',
  '    app-helper "^1"',
  '',
  'jose@^4:',
  '  version "4.0.0"',
  '',
  'jose@5.1.2:',
  '  version "5.1.2"',
  '',
  '"@noble/hashes@^1":',
  '  version "1.2.3"'
].join('\n');

test('Classic selector traces preserve distinct records and terminate on cycles', () => {
  const parsed = readYarnClassic(source, known);
  const graph = classicTraces(parsed, { dependencies: { 'app-helper': '^1' }, devDependencies: { jose: '^4' } }, known);
  assert.equal(graph.status, 'partial');
  assert.equal(graph.recordCount, 5);
  assert.equal(graph.edgeCount, 5);
  assert.equal(graph.unresolvedCount, 2);
  assert.equal(graph.unsupportedCount, 0);
  assert.deepEqual(graph.traces.map(({ descriptor, path, reachable }) => [descriptor, path, reachable]), [
    ['@noble/hashes@^1', ['app-helper@^1', '@noble/hashes@^1'], true],
    ['jose@5.1.2', [], false],
    ['jose@^4', ['jose@^4'], true],
    ['jose@^5', ['app-helper@^1', 'jose@^5'], true]
  ]);
  assert.doesNotMatch(JSON.stringify(graph), /private\.invalid|secret|node_modules/);
});

test('Classic traces decline overrides, conflicting roots and ambiguous dependency records', () => {
  const parsed = readYarnClassic(source, known);
  assert.equal(classicTraces(parsed, { resolutions: { jose: '5.1.2' } }, known), undefined);
  const conflict = classicTraces(parsed, { dependencies: { jose: '^5' }, optionalDependencies: { jose: '^4' } }, known);
  assert.ok(conflict.traces.every(item => !item.reachable));
  assert.equal(conflict.unresolvedCount, 3);
  const ambiguous = readYarnClassic(source.replace('    jose "^5"', '    jose "^5"\n    jose "^4"'), known);
  const graph = classicTraces(ambiguous, { dependencies: { 'app-helper': '^1' } }, known);
  assert.equal(graph.unsupportedCount, 1);
  assert.ok(graph.traces.every(item => !item.reachable));
  const alternate = classicTraces(parsed, { dependencies: { jose: '~5.1' } }, known);
  assert.equal(alternate.traces.find(item => item.descriptor === 'jose@^5').reachable, true);
});

test('Classic graph integration preserves partial package evidence and npm graph separation', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-classic-trace-'));
  try {
    await writeFile(join(root, 'package.json'), JSON.stringify({ dependencies: { 'app-helper': '^1' } }));
    await writeFile(join(root, 'yarn.lock'), source);
    const result = await inventory(root);
    assert.equal(result.graph, null);
    assert.deepEqual(result.resolved, []);
    assert.equal(result.lockfilePackages.length, 3);
    assert.equal(result.lockfileGraphs[0].format, 'classic-v1');
    assert.equal(result.lockfiles[0].status, 'partial');
    assert.ok(result.warnings.length);
    await writeFile(join(root, 'package.json'), JSON.stringify({ resolutions: { jose: '5.1.2' } }));
    const override = await inventory(root);
    assert.equal(override.lockfileGraphs, undefined);
    assert.equal(override.lockfilePackages.length, 3);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('Classic trace depth limit preserves package evidence without reporting an incomplete path', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-classic-depth-'));
  try {
    const records = Array.from({ length: 128 }, (_, i) => {
      const name = 'helper-' + i;
      const next = i === 127 ? 'jose' : 'helper-' + (i + 1);
      return name + '@^1:\n  version "1.0.0"\n  dependencies:\n    ' + next + ' "^1"';
    });
    records.push('jose@^1:\n  version "1.0.0"');
    await writeFile(join(root, 'package.json'), JSON.stringify({ dependencies: { 'helper-0': '^1' } }));
    await writeFile(join(root, 'yarn.lock'), header + records.join('\n\n'));
    const limited = await inventory(root);
    assert.equal(limited.lockfileGraphs, undefined);
    assert.deepEqual(limited.lockfilePackages.map(({ name, version }) => [name, version]), [['jose', '1.0.0']]);
    assert.equal(limited.lockfiles[0].status, 'partial');
    assert.ok(limited.warnings.includes('Yarn Classic selector graph could not be constructed within supported limits'));
    await writeFile(join(root, 'package.json'), JSON.stringify({ dependencies: { 'helper-1': '^1' } }));
    const exact = await inventory(root);
    assert.equal(exact.lockfileGraphs[0].traces[0].path.length, 128);
    assert.equal(exact.lockfileGraphs[0].traces[0].reachable, true);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
