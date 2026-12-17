import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rename, symlink, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, parse } from 'node:path';
import { registerProjectWorkspace } from '../packages/agents/projects.js';

async function fixture(t) {
  const parent = await mkdtemp(join(tmpdir(), 'cb-projects-'));
  t.after(() => rm(parent, { recursive: true, force: true }));
  const root = join(parent, 'workspace');
  await mkdir(join(root, 'apps', 'alpha'), { recursive: true });
  await mkdir(join(root, 'beta'));
  await mkdir(join(parent, 'outside'));
  return { parent, root };
}

const options = () => ({ projects: [{ id: 'project-1', path: 'apps/alpha' }] });

test('project grants are explicit, immutable and separate from report IDs', async t => {
  const { root } = await fixture(t);
  const disabled = await registerProjectWorkspace(root, { projects: [] });
  assert.equal(disabled.projectScanEnabled, false);
  assert.equal(await disabled.resolveProject('project-1'), null);
  const config = options();
  config.projects.push({ id: 'project-2', path: 'beta' });
  const registry = await registerProjectWorkspace(root, config);
  config.projects[0].path = 'beta';
  config.projects.push({ id: 'other', path: 'beta' });
  assert.equal(registry.projectScanEnabled, true);
  assert.equal(Object.isFrozen(registry), true);
  const scope = await registry.resolveProject('project-1');
  assert.equal(Object.isFrozen(scope), true);
  assert.equal(Object.isFrozen(scope.identity), true);
  assert.equal(scope.path.endsWith(join('apps', 'alpha')), true);
  assert.notEqual((await registry.resolveProject('project-2')).path, scope.path);
  for (const id of ['other', 'review-1', 'constructor', 'apps/alpha', '../outside',
    'project-1\\..', 'project-1\0', null, 1]) assert.equal(await registry.resolveProject(id), null);
});

test('project registration rejects path escapes, aliases and overlap', async t => {
  const { root } = await fixture(t);
  for (const path of ['', '.', '..', 'apps/../beta', 'apps//alpha', 'apps/./alpha',
    '/tmp', 'C:/project', 'apps\\alpha', 'apps/.hidden', 'apps/CON.txt',
    'apps/alpha.', 'apps/a:stream', 'apps/a%2falpha', 'node_modules/alpha',
    'apps/credentials', 'apps/dist']) {
    await assert.rejects(registerProjectWorkspace(root, { projects: [{ id: 'p', path }] }), TypeError);
  }
  for (const projects of [Array(33).fill(options().projects[0]),
    [...options().projects, { id: 'project-1', path: 'beta' }],
    [...options().projects, { id: 'p', path: 'APPS/ALPHA' }],
    [...options().projects, { id: 'p', path: 'apps' }],
    [...options().projects, { id: 'p', path: 'apps/alpha/nested' }]]) {
    await assert.rejects(registerProjectWorkspace(root, { projects }), TypeError);
  }
  await assert.rejects(registerProjectWorkspace('.', options()), TypeError);
  await assert.rejects(registerProjectWorkspace(parse(root).root, options()), TypeError);
  await assert.rejects(registerProjectWorkspace(root, { reports: [] }), TypeError);
});

test('missing directories and regular files fail startup without disclosing paths', async t => {
  const { root } = await fixture(t);
  await writeFile(join(root, 'file.js'), '');
  for (const path of ['missing', 'file.js']) {
    await assert.rejects(registerProjectWorkspace(root, { projects: [{ id: 'p', path }] }),
      { message: 'Project workspace unavailable' });
  }
});

test('directory links cannot be registered, including an intermediate link', async t => {
  const { root, parent } = await fixture(t);
  const type = process.platform === 'win32' ? 'junction' : 'dir';
  try {
    await symlink(join(parent, 'outside'), join(root, 'linked'), type);
    await symlink(join(root, 'apps'), join(root, 'alias'), type);
  } catch (error) {
    if (['EPERM', 'EACCES', 'ENOSYS'].includes(error.code)) { t.skip('Directory links unavailable'); return; }
    throw error;
  }
  for (const path of ['linked', 'alias/alpha']) {
    await assert.rejects(registerProjectWorkspace(root, { projects: [{ id: 'p', path }] }),
      { message: 'Project workspace unavailable' });
  }
});

test('replacement of a registered project revokes its lookup', async t => {
  const { root } = await fixture(t);
  const registry = await registerProjectWorkspace(root, options());
  await rename(join(root, 'apps', 'alpha'), join(root, 'apps', 'old'));
  await mkdir(join(root, 'apps', 'alpha'));
  assert.equal(await registry.resolveProject('project-1'), null);
});

test('replacement of the workspace revokes all project lookups', async t => {
  const { root, parent } = await fixture(t);
  const registry = await registerProjectWorkspace(root, options());
  await rename(root, join(parent, 'old'));
  await mkdir(join(root, 'apps', 'alpha'), { recursive: true });
  assert.equal(await registry.resolveProject('project-1'), null);
});

test('project registrations capture indexed fields once and reject inherited or sparse grants', async t => {
  const { root } = await fixture(t);
  const projects = options().projects;
  const entry = projects[0];
  let idReads = 0, pathReads = 0;
  Object.defineProperty(entry, 'id', { get() { return ++idReads === 1 ? 'project-1' : 'other'; } });
  Object.defineProperty(entry, 'path', { get() { return ++pathReads === 1 ? 'apps/alpha' : 'beta'; } });
  projects[Symbol.iterator] = function* () { yield { id: 'other', path: 'beta' }; };
  const pending = registerProjectWorkspace(root, { projects });
  projects[0] = { id: 'other', path: 'beta' };
  const registry = await pending;
  assert.equal(idReads, 1);
  assert.equal(pathReads, 1);
  assert.ok((await registry.resolveProject('project-1')).path.endsWith(join('apps', 'alpha')));
  assert.equal(await registry.resolveProject('other'), null);
  const empty = [];
  empty[Symbol.iterator] = function* () { yield { id: 'other', path: 'beta' }; };
  assert.equal((await registerProjectWorkspace(root, { projects: empty })).projectScanEnabled, false);
  const inherited = Array(1);
  Object.setPrototypeOf(inherited, Object.assign(Object.create(Array.prototype), { 0: options().projects[0] }));
  for (const invalid of [Array(1), inherited, Array(33)]) {
    invalid[Symbol.iterator] = function* () { yield options().projects[0]; };
    await assert.rejects(registerProjectWorkspace(root, { projects: invalid }), TypeError);
  }
});
