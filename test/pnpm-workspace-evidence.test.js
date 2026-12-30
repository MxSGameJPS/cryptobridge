import test from 'node:test';
import assert from 'node:assert/strict';
import { link, symlink } from 'node:fs/promises';
import { join } from 'node:path';
import { openScope } from '../packages/core/read-source.js';
import { inventory } from '../packages/inventory/index.js';
import { collectAdapterEvidence } from '../packages/inventory/adapter-lockfiles.js';
import { pnpmV9Packages } from '../packages/inventory/pnpm-v9.js';
import { pnpmWorkspacePatterns } from '../packages/inventory/pnpm-workspace.js';
import { scan, scanRestricted } from '../packages/scanner/scan.js';
import { project, both, use, npmLock, installed, pnpm } from './adapter-fixtures.js';

const known = new Set(['bcryptjs']);
const manifest = { name: 'fixture', version: '1.0.0', private: true };
const lines = (...items) => items.join('\n') + '\n';
const tools = (importers = lines('importers:', '', '  .:', '    configDependencies: {}',
  '    packageManagerDependencies:', '      pnpm:', '        specifier: 12.30.1', '        version: 12.30.1')) =>
  "---\nlockfileVersion: '9.0'\n\n" + importers + '\npackages:\n\n  bcryptjs@1.0.0: {}\n\nsnapshots:\n\n  bcryptjs@1.0.0: {}\n\n---\n';
const lock = (version = '2.4.3', importers = []) => tools() +
  pnpm([version]).replace('\npackages:', importers.map(name => `  ${name}: {}\n`).join('') + '\npackages:');

test('a tools document that lists its keys under the only importer is accepted', () => {
  const plain = pnpm(['2.4.3']);
  const expected = pnpmV9Packages(plain, known);
  assert.deepEqual(expected.map(item => item.version), ['2.4.3']);
  const variants = [
    tools(),
    tools(lines('importers:', '  .:', '    configDependencies: {}')),
    tools(lines('importers:', '  .:', '    configDependencies:')),
    tools(lines('importers:', '  .:', '    packageManagerDependencies:', '      pnpm:', '        version: 12.30.1')),
    tools(lines('importers:', "  '.':", '    configDependencies: {}')),
    tools(lines('importers:', '  ".":', '  # comment', '    packageManagerDependencies: {}'))
  ];
  for (const value of variants) {
    assert.deepEqual(pnpmV9Packages(value + plain, known), expected, value);
    assert.deepEqual(pnpmV9Packages((value + plain).replace(/\n/g, '\r\n'), known), expected, value);
  }
});

test('other importer shapes in the tools document are refused', () => {
  const field = '    configDependencies: {}';
  for (const importers of [
    lines('importers:', '  .:', field, '  packages/a:', field),
    lines('importers:', '  packages/a:', field),
    lines('importers:', '  .:', '    dependencies:', '      pnpm:', '        version: 1.0.0'),
    lines('importers:', '  .:', field, '    devDependencies: {}'),
    lines('importers:', '  .: &anchor', field),
    lines('importers:', '  .: {}'),
    lines('importers:', '  .:'),
    lines('importers:', '  .:', '    configDependencies: &anchor'),
    lines('importers:', '  .:', '    configDependencies: { pnpm: 1.0.0 }'),
    lines('importers: {}'),
    lines('importers: &anchor', '  .:', field),
    lines('importers:', '   .:', field),
    lines('importers:', '  .:', '     configDependencies: {}'),
    lines('importers:', '  .:', '   configDependencies: {}'),
    lines('importers:', '  .:', field, field),
    lines('importers:', '  .:', field, '      pnpm: 1.0.0'),
    lines('importers:', '  .:', '      pnpm: 1.0.0'),
    lines('settings:', '  .:', field)
  ]) assert.equal(pnpmV9Packages(tools(importers) + pnpm(['2.4.3']), known), undefined, importers);
  const long = tools(lines('importers:', '  .:', '    configDependencies:', '      ' + 'x'.repeat(8193)));
  assert.throws(() => pnpmV9Packages(long + pnpm(['2.4.3']), known), /limit/);
});

test('inventory reads the second document of a pnpm 12 lockfile', async () => {
  await project({ 'package.json': manifest, 'pnpm-lock.yaml': lock() }, async root => {
    const result = await inventory(root);
    assert.deepEqual(result.lockfiles, [{ file: 'pnpm-lock.yaml', status: 'partial' }]);
    assert.deepEqual(result.lockfilePackages.map(item => item.version), ['2.4.3']);
  });
});

const exact = base => ({ base, wildcard: false });
const star = base => ({ base, wildcard: true });

test('simple pnpm-workspace.yaml package lists are read', () => {
  for (const [source, expected] of [
    ['packages:\n  - packages/*\n  - apps/web\n', [star('packages'), exact('apps/web')]],
    ['packages:\n- packages/*\n- ./apps/web/\n', [star('packages'), exact('apps/web')]],
    ["packages:\r\n    - 'packages/*' # one\r\n\r\n    # two\r\n    - \"apps/@scope\"\r\n", [star('packages'), exact('apps/@scope')]],
    ['# head\ncatalog:\n  jose: ^5\nonlyBuiltDependencies:\n- esbuild\n-\n  name: x\npackages: # list\n  - a # tail\n' +
      'notes: |\n  packages:\n    - ../b\nsharedWorkspaceLockfile: false\nextra: [x]\n', [exact('a')]]
  ]) assert.deepEqual(pnpmWorkspacePatterns(source), expected, source);
});

test('anything ambiguous in pnpm-workspace.yaml refuses the whole list', () => {
  const list = item => 'packages:\n  - a\n  - ' + item + '\n';
  for (const source of [
    '', 'catalog:\n  a: 1\n', 'packages:\n', 'packages:\ncatalog:\n  a: 1\n', 'packages: [a]\n', 'packages: &x\n  - a\n',
    'packages: {}\n', list('!b'), list("'!b'"), list('b/**'), list('.'), list('../b'), list('*'), list('@scope/b'),
    list('-b'), list('b: c'), list('&x b'), list('!!str b'), list('[b]'), list('|'), list("''"), list(''),
    list('- b'), list('"b\\c"'), list("'b''c'"), list('b c'), list('node_modules/b'), 'packages:\n  - a\n    - b\n',
    'packages:\n  - a\n   b\n', 'packages:\n  - a\n- b\n', 'packages:\n  - a\n  c: d\n', 'packages:\n  -\n',
    'packages:\n\t- a\n', 'packages:\n  - a\rb\n', 'packages:\n  - a\npackages:\n  - b\n',
    'x: 1\nx: 2\npackages:\n  - a\n', '---\npackages:\n  - a\n', 'packages:\n  - a\n...\n', '%YAML 1.2\npackages:\n  - a\n',
    "'packages':\n  - a\n", '<<: *x\npackages:\n  - a\n', '{packages: [a]}\n', '[a]\n', '  packages:\n    - a\n',
    'x: 1\n- b\npackages:\n  - a\n', '- b\npackages:\n  - a\n', 'x:1\npackages:\n  - a\n',
    'packages:\n' + Array.from({ length: 129 }, (_, i) => '  - p' + i + '\n').join(''),
    'packages:\n  - a\n' + '\n'.repeat(20000), 'packages:\n  - a\n# ' + 'x'.repeat(8192) + '\n'
  ]) assert.equal(pnpmWorkspacePatterns(source), undefined, source.slice(0, 80));
});

const states = result => result.operations.map(item => [item.file, item.libraryVersion.status]).sort();
const member = folder => ({ [folder + '/package.json']: { name: folder.split('/').at(-1) }, [folder + '/index.js']: use() });
const yaml = (...items) => 'packages:\n' + items.map(item => `  - ${item}\n`).join('');
const workspace = (extra = {}) => ({ 'package.json': manifest, ...member('packages/a'), 'packages/a/src/x.js': use(),
  ...member('apps/web'), ...member('tools'), 'pnpm-workspace.yaml': yaml("'packages/*'", 'apps/web'),
  'pnpm-lock.yaml': lock('2.4.3', ['packages/a', 'apps/web', 'tools']), ...extra });

test('pnpm workspace folders are verified when the lockfile lists them', async () => {
  await project(workspace(), async root => {
    for (const result of await both(root)) {
      assert.deepEqual(states(result), [['apps/web/index.js', 'verified'], ['packages/a/index.js', 'verified'],
        ['packages/a/src/x.js', 'verified'], ['tools/index.js', 'unverified']]);
      assert.deepEqual(result.semanticSkipped.map(item => [item.file, item.reason]),
        [['tools/index.js', 'crypto-library-version-unverified']]);
    }
  });
  await project(workspace({ 'pnpm-lock.yaml': lock('9.0.0', ['packages/a', 'apps/web']) }), async root => {
    for (const result of await both(root)) {
      assert.deepEqual(states(result), [['tools/index.js', 'unverified']]);
      assert.deepEqual(result.semanticSkipped.filter(item => item.reason === 'crypto-library-unsupported')
        .map(item => item.file).sort(), ['apps/web/index.js', 'packages/a/index.js', 'packages/a/src/x.js']);
    }
  });
});

async function expectUnverified(files, detail) {
  await project({ 'package.json': manifest, ...member('packages/b'), ...files }, async root => {
    for (const result of await both(root)) {
      assert.deepEqual(states(result), [['packages/b/index.js', 'unverified']], detail);
    }
  });
}

test('refused or unlisted pnpm workspace folders stay unverified', async () => {
  const locked = { 'pnpm-lock.yaml': lock('2.4.3', ['packages/b']) };
  for (const [detail, content] of Object.entries({
    negation: yaml("'packages/*'", "'!packages/b'"),
    globstar: yaml("'packages/**'"),
    inline: "packages: ['packages/*']\n",
    malformed: "packages:\n  - 'packages/*\n"
  })) await expectUnverified({ ...locked, 'pnpm-workspace.yaml': content }, detail);
  await expectUnverified({ 'pnpm-workspace.yaml': yaml("'packages/*'") + 'sharedWorkspaceLockfile: false\n',
    'pnpm-lock.yaml': lock() }, 'missing importer');
  await expectUnverified({ 'pnpm-workspace.yaml': yaml('apps/*'), ...locked }, 'importer outside patterns');
  await expectUnverified({ 'pnpm-workspace.yaml': yaml('packages/*'),
    'package-lock.json': installed(['bcryptjs', '2.4.3']) }, 'no pnpm lockfile');
});

test('pnpm-workspace.yaml is read under the same restrictions as the lockfile', async () => {
  const verified = [['packages/b/index.js', 'verified']];
  const unverified = [['packages/b/index.js', 'unverified']];
  const files = { 'package.json': manifest, ...member('packages/b'), 'pnpm-lock.yaml': lock('2.4.3', ['packages/b']) };
  await project({ ...files, 'other/ws.yaml': yaml('packages/*') }, async root => {
    await link(join(root, 'other/ws.yaml'), join(root, 'pnpm-workspace.yaml'));
    assert.deepEqual(states(await scan(root)), verified);
    assert.deepEqual(states(await scanRestricted(await openScope(root))), unverified);
  });
  const large = yaml('packages/*') + ('# ' + 'x'.repeat(8000) + '\n').repeat(140);
  await expectUnverified({ 'pnpm-lock.yaml': files['pnpm-lock.yaml'], 'pnpm-workspace.yaml': large }, 'over 1 MiB');
});

test('a pnpm-workspace.yaml linked from outside the project is not followed', async t => {
  await project({ 'ws.yaml': yaml('packages/*') }, outside => project(
    { 'package.json': manifest, ...member('packages/b'), 'pnpm-lock.yaml': lock('2.4.3', ['packages/b']) }, async root => {
      try {
        await symlink(join(outside, 'ws.yaml'), join(root, 'pnpm-workspace.yaml'), 'file');
      } catch (error) {
        if (error.code !== 'EPERM') throw error;
        return t.skip('file symlinks are not permitted');
      }
      for (const result of await both(root)) {
        assert.deepEqual(states(result), [['packages/b/index.js', 'unverified']]);
      }
    }));
});

test('adapter evidence records the workspace file digest and honours expiry', async () => {
  await project(workspace({ 'pnpm-lock.yaml': lock('2.4.3', ['packages/a']) }), async root => {
    const scope = await openScope(root);
    const read = result => result.digests.map(([path]) => path).includes(join(scope.path, 'pnpm-workspace.yaml'));
    const evidence = await collectAdapterEvidence(scope, ['bcryptjs']);
    assert.deepEqual(evidence.workspaces, [exact('packages/a')]);
    assert.equal(read(evidence), true);
    assert.deepEqual(evidence.lockfiles.map(Object.keys), [['file', 'kind', 'packages']]);
    const expired = await collectAdapterEvidence(scope, ['bcryptjs'], { expired: () => true });
    assert.deepEqual(expired.workspaces, []);
    assert.equal(read(expired), false);
  });
});

test('package.json workspaces keep working with pnpm without a usable workspace file', async () => {
  for (const extra of [{}, { 'pnpm-workspace.yaml': yaml("'!packages/b'") }]) {
    await project({ 'package.json': { ...manifest, workspaces: ['packages/*'] }, ...member('packages/b'),
      'pnpm-lock.yaml': lock(), ...extra }, async root => {
      for (const result of await both(root)) assert.deepEqual(states(result), [['packages/b/index.js', 'verified']]);
    });
  }
  await project({ 'package.json': manifest, ...member('packages/b'),
    'package-lock.json': npmLock({ 'node_modules/bcryptjs': { version: '2.4.3' } }) }, async root => {
    for (const result of await both(root)) assert.deepEqual(states(result), [['packages/b/index.js', 'unverified']]);
  });
});
