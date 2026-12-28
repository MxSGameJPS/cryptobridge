import test from 'node:test';
import assert from 'node:assert/strict';
import { createReportExecutor } from '../packages/agents/executor.js';
import { project, both, use, npmLock, yarnClassic, yarnModern, pnpm, bun } from './adapter-fixtures.js';

const manifest = { name: 'fixture', version: '1.0.0', private: true };
const registry = 'https://registry.npmjs.org/bcryptjs/-/bcryptjs-2.4.3.tgz';
const npm = resolved => npmLock({ 'node_modules/bcryptjs': { version: '2.4.3', ...(resolved === undefined ? {} : { resolved }) } });

async function expectStatus(lockfile, content, expected, detail) {
  await project({ 'package.json': manifest, 'index.js': use(), [lockfile]: content }, async root => {
    for (const result of await both(root)) {
      assert.deepEqual(result.operations.map(item => item.libraryVersion.status), [expected], detail);
      assert.equal(result.operations[0].algorithm, expected === 'verified' ? 'bcrypt' : null, detail);
    }
  });
}

test('npm accepts only a registry tarball of the same package and version', async () => {
  for (const resolved of [undefined, registry, registry + '#da39a3ee',
    'http://mirror.example/api/npm/all/bcryptjs/-/bcryptjs-2.4.3.tgz?token=1']) {
    await expectStatus('package-lock.json', npm(resolved), 'verified', String(resolved));
  }
  for (const resolved of ['git+ssh://git@github.com/outro/bcryptjs.git#abc', 'file:../fork.tgz',
    'https://codeload.github.com/outro/bcryptjs/tar.gz/abc', 'https://example.com/bcryptjs-2.4.3.tgz',
    'https://registry.npmjs.org/other/-/other-2.4.3.tgz', 'https://registry.npmjs.org/bcryptjs/-/bcryptjs-2.4.2.tgz',
    'https://example.com/x?u=/bcryptjs/-/bcryptjs-2.4.3.tgz', 7]) {
    await expectStatus('package-lock.json', npm(resolved), 'unverified', String(resolved));
  }
});

test('the agent scan reports a fork with the same number as unresolved', async () => {
  await project({ 'app/package.json': manifest, 'app/index.js': use(),
    'app/package-lock.json': npm('git+ssh://git@github.com/outro/bcryptjs.git#abc') }, async root => {
    const executor = await createReportExecutor(root, { reports: [], projects: [{ id: 'app', path: 'app' }] });
    const summary = await executor.scanProject('app');
    assert.equal(summary.counts.unresolvedOperations, 1);
    assert.equal(summary.coverage.analysisIncomplete, true);
  });
});

test('yarn classic checks where each record was resolved from', async () => {
  const lock = resolved => yarnClassic([['bcryptjs@^2.4.0', '2.4.3']]) + `  resolved "${resolved}"\n`;
  await expectStatus('yarn.lock', lock('https://registry.yarnpkg.com/bcryptjs/-/bcryptjs-2.4.3.tgz#da39a3ee'), 'verified');
  for (const resolved of ['git+ssh://git@github.com/outro/bcryptjs.git#abc', 'file:../fork.tgz',
    'https://codeload.github.com/outro/bcryptjs/tar.gz/abc']) {
    await expectStatus('yarn.lock', lock(resolved), 'unverified', resolved);
  }
});

test('yarn modern patches and non-registry resolutions stay unverified', async () => {
  const plain = ['bcryptjs', '2.4.3'];
  const record = (selector, resolution) => `\n"${selector}":\n  version: 2.4.3\n  resolution: "${resolution}"\n  languageName: node\n  linkType: hard\n`;
  await expectStatus('yarn.lock', yarnModern([plain]), 'verified');
  for (const [selector, resolution] of [
    ['bcryptjs@patch:bcryptjs@npm%3A2.4.3#./fix.patch', 'bcryptjs@patch:bcryptjs@npm%3A2.4.3#./fix.patch::version=2.4.3&hash=abc'],
    ['bcryptjs@https://github.com/outro/bcryptjs.git', 'bcryptjs@https://github.com/outro/bcryptjs.git#commit=abc'],
    ['bcryptjs@npm:2.4.3', 'bcryptjs@npm:2.4.3::__archiveUrl=https%3A%2F%2Fexample.com%2Ffork.tgz']
  ]) await expectStatus('yarn.lock', yarnModern([plain]) + record(selector, resolution), 'unverified', resolution);
});

test('pnpm patches, overrides and non-registry resolutions stay unverified', async () => {
  const base = pnpm(['2.4.3']);
  const resolution = value => base.replace('resolution: {integrity: sha512-x}', 'resolution: ' + value);
  await expectStatus('pnpm-lock.yaml', base, 'verified');
  await expectStatus('pnpm-lock.yaml', resolution(`{integrity: sha512-x, tarball: ${registry}}`), 'verified', 'mirror');
  await expectStatus('pnpm-lock.yaml', base.replace('importers:', 'overrides:\n  bcryptjs: ^2.4.0\n\nimporters:'), 'verified', 'range override');
  const cases = {
    'fork tarball': resolution('{tarball: https://codeload.github.com/outro/bcryptjs/tar.gz/abc}'),
    'local tarball': resolution('{integrity: sha512-x, tarball: file:../fork.tgz}'),
    git: resolution('{type: git, repo: ssh://git@github.com/outro/bcryptjs.git, commit: abc}'),
    'block git': base.replace('resolution: {integrity: sha512-x}', 'resolution:\n      repo: ssh://git@github.com/o/b.git\n      commit: abc\n      type: git'),
    'patched version': pnpm(['2.4.3'], '      bcryptjs:\n        specifier: ^2.4.3\n        version: 2.4.3(patch_hash=abc)\n'),
    'patched snapshot': base + '\nsnapshots:\n\n  bcryptjs@2.4.3(patch_hash=abc): {}\n',
    'patched dependencies': base.replace('importers:', 'patchedDependencies:\n  bcryptjs@2.4.3:\n    hash: abc\n    path: patches/b.patch\n\nimporters:'),
    'override alias': base.replace('importers:', "overrides:\n  bcryptjs: npm:other@1.0.0\n\nimporters:"),
    'nested override': base.replace('importers:', "overrides:\n  'app>bcryptjs@2': file:../fork\n\nimporters:")
  };
  for (const [name, content] of Object.entries(cases)) await expectStatus('pnpm-lock.yaml', content, 'unverified', name);
});

test('bun sources outside a registry and patches stay unverified', async () => {
  const entry = origin => ({ lockfileVersion: 1, packages: { bcryptjs: ['bcryptjs@2.4.3', origin, {}, 'sha512-x'] } });
  for (const origin of ['', registry, 'https://mirror.example/npm/']) await expectStatus('bun.lock', entry(origin), 'verified', origin);
  for (const origin of ['file:../fork.tgz', 'https://codeload.github.com/outro/bcryptjs/tar.gz/abc', 'git+ssh://git@github.com/o/b.git']) {
    await expectStatus('bun.lock', entry(origin), 'unverified', origin);
  }
  await expectStatus('bun.lock', { ...bun([['bcryptjs', 'bcryptjs@2.4.3']]), patchedDependencies: { 'bcryptjs@2.4.3': 'patches/b.patch' } }, 'unverified', 'patched');
});
