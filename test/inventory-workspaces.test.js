import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { inventory } from '../packages/inventory/index.js';
import { dependencyGraph, traceDependencies } from '../packages/inventory/graph.js';

async function fixture(files, run) {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-inventory-'));
  try {
    for (const [file, value] of Object.entries(files)) {
      const path = join(root, file);
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, typeof value === 'string' ? value : JSON.stringify(value));
    }
    await run(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test('review CB-12 recognizes all fourteen additional packages named in the review', async () => {
  const names = ['tweetnacl', 'node-rsa', 'openpgp', 'bcryptjs', 'jwt-simple', 'sjcl', 'ssh2',
    'node-jose', 'scrypt-js', 'js-sha256', 'md5', 'sha1', '@peculiar/webcrypto', 'asn1.js'];
  const dependencies = Object.fromEntries(names.map(name => [name, '^1.0.0']));
  const packages = { '': { dependencies }, ...Object.fromEntries(names.map(name =>
    ['node_modules/' + name, { version: '1.0.0', resolved: 'https://private.invalid/token' }])) };
  await fixture({ 'package.json': { dependencies }, 'package-lock.json': { lockfileVersion: 3, packages } }, async root => {
    const result = await inventory(root);
    assert.equal(result.dependencies.length, names.length);
    assert.equal(result.resolved.length, names.length);
    assert.ok(result.graph.traces.every(item => item.reachable));
    assert.ok(!JSON.stringify(result).includes('private.invalid'));
    assert.deepEqual(result.warnings, []);
  });
});

test('review CB-12 inventories explicit and wildcard workspace manifests and nested dependencies', async () => {
  const workspaces = ['packages/*', './tools/worker'];
  const packages = {
    '': { workspaces },
    'packages/app': { name: '@demo/app', dependencies: { jose: '1', worker: '*' }, devDependencies: { 'bcryptjs': '1' } },
    'tools/worker': { dependencies: { tweetnacl: '1' } },
    'node_modules/@demo/app': { link: true, resolved: 'packages/app' },
    'node_modules/worker': { link: true, resolved: 'tools/worker' },
    'packages/app/node_modules/jose': { version: '1.0.0' },
    'node_modules/jose': { version: '2.0.0' },
    'node_modules/bcryptjs': { version: '1.0.0' },
    'node_modules/tweetnacl': { version: '1.0.0' }
  };
  await fixture({
    'package.json': { workspaces },
    'packages/app/package.json': packages['packages/app'],
    'tools/worker/package.json': packages['tools/worker'],
    'package-lock.json': { lockfileVersion: 3, packages }
  }, async root => {
    const report = await inventory(root);
    assert.deepEqual(report.workspaces, ['packages/app', 'tools/worker']);
    assert.deepEqual(report.dependencies.map(({ name, workspace }) => [name, workspace]),
      [['jose', 'packages/app'], ['bcryptjs', 'packages/app'], ['tweetnacl', 'tools/worker']]);
    assert.equal(report.graph.unsupportedCount, 0);
    assert.equal(report.graph.unresolvedCount, 0);
    assert.deepEqual(report.warnings, []);
    const paths = new Map(report.graph.traces.map(item => [item.location, item.path]));
    assert.deepEqual(paths.get('packages/app/node_modules/jose'), ['', 'packages/app', 'packages/app/node_modules/jose']);
    assert.deepEqual(paths.get('node_modules/tweetnacl'), ['', 'tools/worker', 'node_modules/tweetnacl']);
    assert.deepEqual(paths.get('node_modules/bcryptjs'), ['', 'packages/app', 'node_modules/bcryptjs']);
    assert.deepEqual(paths.get('node_modules/jose'), []);
    const graph = dependencyGraph({ lockfileVersion: 3, packages });
    assert.ok(graph.edges.some(edge => edge.from === 'packages/app' && edge.to === 'tools/worker'));
  });
});

test('review CB-12 reports unsupported package managers and unsupported workspace patterns', async () => {
  await fixture({
    'package.json': { workspaces: ['packages/**', '../outside', 'packages/app'], dependencies: { jose: '1' } },
    'packages/app/package.json': { dependencies: { openpgp: '1' } },
    'pnpm-lock.yaml': 'lockfileVersion: 9',
    'yarn.lock': '# yarn lockfile',
    'bun.lock': '{}',
    'bun.lockb': 'not parsed'
  }, async root => {
    const result = await inventory(root);
    assert.deepEqual(result.workspaces, ['packages/app']);
    assert.equal(result.graph, null);
    assert.equal(result.lockfiles.length, 4);
    assert.ok(result.lockfiles.every(item => item.status === 'unsupported'));
    assert.ok(result.warnings.includes('Unsupported workspace patterns'));
    assert.ok(result.warnings.includes('Workspace dependency graph requires a supported npm lockfile'));
    assert.equal(result.dependencies.length, 2);
  });
});

test('review CB-12 refuses external or undeclared workspace links', () => {
  const graph = dependencyGraph({ lockfileVersion: 3, packages: {
    '': { workspaces: ['packages/*'], dependencies: { external: '1', undeclared: '1', wrong: '1' } },
    'node_modules/external': { link: true, resolved: '../outside' },
    'node_modules/undeclared': { link: true, resolved: 'elsewhere/undeclared' },
    'node_modules/wrong': { link: true, resolved: 'packages/app' },
    'packages/app': { name: 'app' },
    'elsewhere/undeclared': {},
    '../outside': {},
    '/private/node_modules/jose': {}
  } });
  assert.equal(graph.unresolved.length, 3);
  assert.ok(graph.unsupported.length >= 5);
  assert.ok(!JSON.stringify(graph).includes('/private/'));
  assert.ok(traceDependencies(graph, ['node_modules/external'])[0].reachable === false);
});

test('review CB-12 skips symbolic workspace directories rather than reading outside the root', async t => {
  const outside = await mkdtemp(join(tmpdir(), 'cryptobridge-outside-'));
  try {
    await writeFile(join(outside, 'package.json'), JSON.stringify({ dependencies: { jose: '1' } }));
    await fixture({ 'package.json': { workspaces: ['packages/*', 'linked'] }, 'packages/local/package.json': {} }, async root => {
      try {
        await symlink(outside, join(root, 'linked'), 'junction');
        await symlink(outside, join(root, 'packages', 'escape'), 'junction');
      } catch (error) {
        if (['EPERM', 'EACCES', 'ENOSYS'].includes(error.code)) { t.skip('symlink creation unavailable'); return; }
        throw error;
      }
      const report = await inventory(root);
      assert.deepEqual(report.workspaces, ['packages/local']);
      assert.deepEqual(report.dependencies, []);
      assert.ok(report.warnings.includes('Workspace symbolic link skipped'));
      assert.ok(!JSON.stringify(report).includes(outside));
    });
  } finally {
    await rm(outside, { recursive: true, force: true });
  }
});

test('npm shrinkwrap takes precedence over package-lock and is not silently bypassed on failure', async () => {
  const packages = { '': { dependencies: { jose: '1' } }, 'node_modules/jose': { version: '1.0.0' } };
  await fixture({
    'package.json': { dependencies: { jose: '1' } },
    'npm-shrinkwrap.json': { lockfileVersion: 3, packages },
    'package-lock.json': { lockfileVersion: 3, packages: { '': {} } }
  }, async root => {
    const result = await inventory(root);
    assert.deepEqual(result.lockfiles, [
      { file: 'package-lock.json', status: 'superseded' },
      { file: 'npm-shrinkwrap.json', status: 'parsed' }
    ]);
    assert.equal(result.resolved[0].name, 'jose');
    assert.deepEqual(result.warnings, []);
    await writeFile(join(root, 'npm-shrinkwrap.json'), 'invalid JSON');
    const invalid = await inventory(root);
    assert.equal(invalid.resolved.length, 0);
    assert.equal(invalid.lockfiles[1].status, 'unreadable');
    assert.ok(invalid.warnings.length);
  });
});

test('CR-01 retains inventory results at the npm package and workspace-pattern limits', async () => {
  const workspaces = Array.from({ length: 128 }, (_, index) => 'packages/group-' + index + '/*');
  const packages = { '': { workspaces }, 'node_modules/jose': { version: '1.0.0' } };
  for (let index = 0; index < 19998; index++) packages['node_modules/fixture-' + index] = {};
  await fixture({ 'package.json': {}, 'package-lock.json': { lockfileVersion: 3, packages } }, async root => {
    const result = await inventory(root, { maxDurationMs: 30000 });
    assert.equal(result.incomplete, undefined);
    assert.equal(result.graph.packageCount, 20000);
    assert.equal(result.graph.edgeCount, 0);
    assert.equal(result.resolved[0].name, 'jose');
    assert.deepEqual(result.warnings, []);
  });
});

test('inventory returns explicit incomplete evidence when its worker budget expires', async () => {
  await fixture({ 'package.json': { dependencies: { jose: '1' } } }, async root => {
    await assert.rejects(inventory(root, { maxDurationMs: 0 }), /maxDurationMs/);
    const result = await inventory(root, { maxDurationMs: 1 });
    assert.equal(result.incomplete, true);
    assert.deepEqual(result.warnings, ['Inventory processing time limit reached']);
    assert.deepEqual(result.dependencies, []);
    const completed = await inventory(root);
    assert.equal(completed.incomplete, undefined);
    assert.equal(completed.dependencies[0].name, 'jose');
  });
});

test('npm dependency tracing rejects excessive path expansion', () => {
  const nodes = ['', ...Array.from({ length: 128 }, (_, index) => 'node_modules/fixture-' + index)];
  const edges = nodes.slice(1).map((to, index) => ({ from: nodes[index], to }));
  assert.throws(() => traceDependencies({ nodes, edges }, [nodes.at(-1)]), /trace limit/);
  assert.deepEqual(traceDependencies({ nodes, edges }, [nodes[1]])[0].path, nodes.slice(0, 2));
});

test('RV-01 inventory deadlines during startup do not abort the caller', { timeout: 120000 }, async () => {
  await fixture({ 'package.json': { dependencies: { jose: '1' } } }, async root => {
    const moduleUrl = new URL('../packages/inventory/index.js', import.meta.url).href;
    const script = `
      import assert from 'node:assert/strict';
      import { inventory } from ${JSON.stringify(moduleUrl)};
      for (let repeat = 0; repeat < 2; repeat++) {
        for (const maxDurationMs of [1, 20, 60, 100, 140, 150, 180, 200, 220, 240, 280, 400]) {
          const result = await inventory(process.argv[1], { maxDurationMs });
          if (result.incomplete) {
            assert.deepEqual(result.warnings, ['Inventory processing time limit reached']);
            assert.deepEqual(result.dependencies, []);
          } else {
            assert.deepEqual(result.warnings, []);
            assert.equal(result.dependencies[0].name, 'jose');
          }
        }
      }
      const complete = await inventory(process.argv[1]);
      assert.equal(complete.dependencies[0].name, 'jose');
      assert.equal(complete.incomplete, undefined);
      console.log('completed');
    `;
    const { stdout } = await promisify(execFile)(process.execPath,
      ['--input-type=module', '-e', script, root], { timeout: 110000 });
    assert.equal(stdout.trim(), 'completed');
  });
});
