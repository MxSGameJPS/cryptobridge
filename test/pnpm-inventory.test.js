import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pnpmV9Packages } from '../packages/inventory/pnpm-v9.js';
import { inventory } from '../packages/inventory/index.js';
import { migrationWorklist } from '../packages/migration/evidence.js';

const known = new Set(['jose', '@noble/ciphers']);
const sample = [
  "lockfileVersion: '9.0'",
  'settings:',
  '  autoInstallPeers: true',
  'importers:',
  '  .:',
  '    dependencies:',
  '      jose:',
  '        specifier: ^5.0.0',
  '        version: 5.1.2',
  'packages:',
  "  '@noble/ciphers@2.4.0':",
  '    resolution: {integrity: sha512-test}',
  '  jose@5.1.2:',
  '    resolution: {tarball: https://private.invalid/secret}',
  '  jose@4.0.1: {}',
  '  unrelated@1.0.0: {}',
  '  jose@file:../outside: {}',
  'snapshots:',
  '  jose@5.1.2: {}',
  '  jose@9.9.9: {}'
].join('\n');

test('pnpm v9 extracts package keys only and ignores snapshots and registry metadata', () => {
  const result = pnpmV9Packages(sample.replace(/\n/g, '\r\n'), known);
  assert.deepEqual(result.map(({ name, version }) => [name, version]), [
    ['@noble/ciphers', '2.4.0'], ['jose', '4.0.1'], ['jose', '5.1.2']
  ]);
  assert.ok(result.every(item => item.file === 'pnpm-lock.yaml'));
  assert.doesNotMatch(JSON.stringify(result), /private\.invalid|secret|sha512-test|outside|9\.9\.9/);
});

test('pnpm v9 refuses ambiguous section boundaries and unsupported layouts', () => {
  for (const source of [
    sample.replace("'9.0'", "'6.0'"),
    sample.replace('packages:', 'packages: &anchor'),
    sample + '\npackages:\n  jose@1.0.0: {}',
    sample + '\n---\nlockfileVersion: 9.0',
    sample.replace('  jose@4.0.1: {}', '\t jose@4.0.1: {}'),
    sample.replace('  jose@4.0.1: {}', '   jose@4.0.1: {}'),
    sample.replace('packages:', 'packages: {jose@5.1.2: {}}'),
    sample.replace('packages:', 'packages: {}'),
    sample.replace('  jose@4.0.1: {}', '  jose@4.0.1: {}\n    resolution: {integrity: invalid}'),
    sample.replace('settings:', 'settings: true')
  ]) assert.equal(pnpmV9Packages(source, known), undefined, source);
  assert.throws(() => pnpmV9Packages(sample.replace('  jose@4.0.1: {}', '  jose@5.1.2: {}'), known), /Duplicate/);
  assert.throws(() => pnpmV9Packages(sample + '\n' + 'x'.repeat(8193), known), /limit/);
});

test('pnpm and Yarn lockfile evidence retain distinct provenance and incomplete migration coverage', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-pnpm-'));
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'pnpm-lock.yaml'), sample);
    await writeFile(join(root, 'yarn.lock'), '# yarn lockfile v1\n\njose@^5.0.0:\n  version "5.1.2"\n');
    const result = await inventory(root);
    assert.deepEqual(result.lockfiles, [
      { file: 'yarn.lock', status: 'partial' }, { file: 'pnpm-lock.yaml', status: 'partial' }
    ]);
    assert.deepEqual(result.resolved, []);
    assert.equal(result.graph, null);
    assert.equal(result.lockfilePackages.length, 4);
    assert.equal(result.lockfilePackages.filter(item => item.name === 'jose' && item.version === '5.1.2').length, 2);
    const plan = migrationWorklist({ inventory: result, coverage: { truncated: false } });
    assert.equal(plan.incomplete, true);
    assert.equal(plan.lockfilePackages.length, 4);
    await writeFile(join(root, 'pnpm-lock.yaml'), sample + '\npackages:\n  jose@1.0.0: {}');
    const ambiguous = await inventory(root);
    assert.equal(ambiguous.lockfiles[1].status, 'unsupported');
    assert.equal(ambiguous.lockfilePackages.length, 1);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
