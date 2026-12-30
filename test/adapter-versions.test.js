import test from 'node:test';
import assert from 'node:assert/strict';
import { link } from 'node:fs/promises';
import { join } from 'node:path';
import { verifyAdapterVersions } from '../packages/scanner/adapter-versions.js';
import { adapters, supportedVersion } from '../packages/scanner/libraries/index.js';
import { openScope } from '../packages/core/read-source.js';
import { scan, scanRestricted } from '../packages/scanner/scan.js';
import { project, both, use, npmLock, installed, yarnClassic, yarnModern, pnpm, bun } from './adapter-fixtures.js';

const manifest = { name: 'fixture', version: '1.0.0', private: true };
const state = result => result.operations.map(operation => operation.libraryVersion.status);
const unverified = { file: 'index.js', reason: 'crypto-library-version-unverified', libraries: ['bcryptjs'] };
const unsupported = { file: 'index.js', reason: 'crypto-library-unsupported', libraries: ['bcryptjs'] };

async function expectState(files, expected, detail) {
  await project({ 'package.json': manifest, 'index.js': use(), ...files }, async root => {
    for (const result of await both(root)) {
      if (expected === 'verified') {
        assert.deepEqual(result.semanticSkipped, [], detail);
        assert.deepEqual(state(result), ['verified'], detail);
        assert.equal(result.operations[0].algorithm, 'bcrypt', detail);
      } else if (expected === 'unverified') {
        assert.deepEqual(result.semanticSkipped, [unverified], detail);
        assert.deepEqual(state(result), ['unverified'], detail);
        assert.equal(result.operations[0].algorithm, null, detail);
        assert.deepEqual(result.operations[0].possibleAlgorithms, ['bcrypt'], detail);
      } else {
        assert.deepEqual(result.semanticSkipped, [unsupported], detail);
        assert.deepEqual(result.operations, [], detail);
      }
    }
  });
}

test('declared intervals are closed and only plain releases count', () => {
  const inside = { bcryptjs: ['2.0.0', '2.4.3', '3.0.0', '3.0.3'], bcrypt: ['5.0.0', '5.1.1', '6.0.0'],
    'cookie-signature': ['1.0.1', '1.2.2'] };
  const outside = { bcryptjs: ['1.9.9', '2.4.4', '3.0.4', '3.0.0-rc.1', '2.4.3+build', '^2.4.3', 'v2.4.3'],
    bcrypt: ['4.9.9', '5.1.2', '6.0.1'], 'cookie-signature': ['1.0.0', '1.2.3'] };
  assert.deepEqual([...adapters.keys()].sort(),
    ['apache-md5', 'bcrypt', 'bcryptjs', 'cookie-signature', 'nostr-tools', 'notp', 'openpgp', 'otpauth', 'password-hash', 'radius', 'sshpk',
      'unix-crypt-td-js', 'web-push']);
  for (const [name, versions] of Object.entries(inside)) for (const version of versions) assert.equal(supportedVersion(name, version), true, name + ' ' + version);
  for (const [name, versions] of Object.entries(outside)) for (const version of versions) assert.equal(supportedVersion(name, version), false, name + ' ' + version);
});

test('npm lockfiles decide each state', async () => {
  await expectState({ 'package-lock.json': installed(['bcryptjs', '2.4.3']) }, 'verified');
  await expectState({ 'package-lock.json': installed(['bcryptjs', '3.0.4']) }, 'unsupported');
  await expectState({}, 'unverified', 'no lockfile');
  await expectState({ 'package-lock.json': '{' }, 'unverified', 'unreadable');
  await expectState({ 'package-lock.json': { lockfileVersion: 1, dependencies: {} } }, 'unverified', 'unsupported format');
  await expectState({ 'package-lock.json': installed(['bcrypt', '6.0.0']) }, 'unverified', 'package absent');
  await expectState({ 'package-lock.json': installed(['bcryptjs', '3.0.0-rc.1']) }, 'unverified', 'prerelease');
  await expectState({ 'package-lock.json': npmLock({ 'node_modules/bcryptjs': { name: 'other', version: '2.4.3' } }) }, 'unverified', 'alias');
  await expectState({ 'package-lock.json': npmLock({ 'node_modules/bcryptjs': { resolved: 'x', link: true } }) }, 'unverified', 'link');
  await expectState({ 'package-lock.json': installed(['bcryptjs', '2.4.3']), 'npm-shrinkwrap.json': installed(['bcryptjs', '9.0.0']) }, 'unsupported', 'shrinkwrap wins');
  await expectState({ 'package-lock.json': installed(['bcryptjs', '2.4.3']), 'yarn.lock': yarnClassic([['bcryptjs@^3.0.0', '3.0.2']]) }, 'unverified', 'contradiction');
  await expectState({ 'package-lock.json': installed(['bcryptjs', '2.4.3']), 'yarn.lock': yarnClassic([['bcryptjs@^2.4.0', '2.4.3']]) }, 'verified', 'agreement');
  await expectState({ 'package-lock.json': installed(['bcryptjs', '2.4.3']), 'bun.lockb': 'binary' }, 'unverified', 'unreadable second lockfile');
});

test('cookie-signature 1.0.0 is outside the interval and 1.2.2 confirms HMAC with SHA-256', async () => {
  const files = version => ({ 'package.json': manifest, 'index.js': "require('cookie-signature').sign(a, b);",
    'package-lock.json': installed(['cookie-signature', version]) });
  await project(files('1.0.0'), async root => {
    for (const result of await both(root)) {
      assert.deepEqual(result.operations, []);
      assert.deepEqual(result.semanticSkipped, [{ file: 'index.js', reason: 'crypto-library-unsupported', libraries: ['cookie-signature'] }]);
    }
  });
  await project(files('1.2.2'), async root => {
    for (const result of await both(root)) {
      const [operation] = result.operations;
      assert.deepEqual([operation.algorithm, operation.purpose, operation.parameters, operation.libraryVersion],
        ['HMAC', 'mac', { configuredHash: 'SHA-256' }, { status: 'verified', version: '1.2.2' }]);
      assert.equal(operation.possibleAlgorithms, undefined);
    }
  });
});

test('each module of an npm workspace resolves its own copy', async () => {
  const workspaces = { ...manifest, workspaces: ['packages/*'] };
  await project({
    'package.json': workspaces,
    'packages/a/package.json': { name: 'a' }, 'packages/a/index.js': use(),
    'packages/b/package.json': { name: 'b' }, 'packages/b/src/index.js': use(),
    'tools/package.json': { name: 'tools' }, 'tools/index.js': use(),
    'package-lock.json': npmLock({ 'node_modules/bcryptjs': { version: '2.4.3' },
      'packages/b/node_modules/bcryptjs': { version: '4.0.0' } }, { workspaces: ['packages/*'] })
  }, async root => {
    for (const result of await both(root)) {
      assert.deepEqual(result.operations.map(item => [item.file, item.libraryVersion.status]),
        [['packages/a/index.js', 'verified'], ['tools/index.js', 'unverified']]);
      assert.deepEqual(result.semanticSkipped.map(item => [item.file, item.reason]),
        [['packages/b/src/index.js', 'crypto-library-unsupported'], ['tools/index.js', 'crypto-library-version-unverified']]);
    }
  });
});

test('yarn, pnpm and bun confirm only when every listed version is inside', async () => {
  const formats = {
    'yarn.lock classic': versions => ['yarn.lock', yarnClassic(versions.map(v => ['bcryptjs@^' + v, v]))],
    'yarn.lock modern': versions => ['yarn.lock', yarnModern(versions.map(v => ['bcryptjs', v]))],
    'pnpm': versions => ['pnpm-lock.yaml', pnpm(versions)],
    'bun': versions => ['bun.lock', bun(versions.map((v, i) => [i ? 'x' + i + '/bcryptjs' : 'bcryptjs', 'bcryptjs@' + v]))]
  };
  for (const [name, build] of Object.entries(formats)) {
    for (const [versions, expected] of [[['2.4.3'], 'verified'], [['2.4.3', '2.4.4'], 'unverified'], [['2.4.4'], 'unsupported']]) {
      const [file, content] = build(versions);
      await expectState({ [file]: content }, expected, name + ' ' + versions);
    }
  }
});

test('yarn x-ranges are read like any other range', async () => {
  const formats = {
    classic: (range, version) => yarnClassic([[`bcryptjs@^${version}", "bcryptjs@${range}`, version]]),
    modern: (range, version) => yarnModern([['bcryptjs', version, `bcryptjs@npm:^${version}, bcryptjs@npm:${range}`]])
  };
  for (const [name, build] of Object.entries(formats)) {
    await expectState({ 'yarn.lock': build('2.4.x', '2.4.3') }, 'verified', name + ' inside');
    await expectState({ 'yarn.lock': build('2.x', '2.4.4') }, 'unsupported', name + ' outside');
    await expectState({ 'yarn.lock': build('next', '2.4.3') }, 'unverified', name + ' tag');
  }
});

test('several supported versions are reported together and sorted', async () => {
  await project({ 'package.json': manifest, 'index.js': use(),
    'yarn.lock': yarnClassic([['bcryptjs@^3.0.0', '3.0.2'], ['bcryptjs@^2.4.0', '2.4.3']]) }, async root => {
    assert.deepEqual((await scan(root)).operations[0].libraryVersion, { status: 'verified', versions: ['2.4.3', '3.0.2'] });
  });
});

test('an aliased or unreadable record for the same name leaves the version unverified', async () => {
  const real = ['bcryptjs@^2.4.0', '2.4.3'];
  const cases = {
    'classic alias': ['yarn.lock', yarnClassic([real, ['bcryptjs@npm:other@^1.0.0', '1.0.0']])],
    'classic alias only': ['yarn.lock', yarnClassic([['bcryptjs@npm:other@^1.0.0', '1.0.0']])],
    'classic file': ['yarn.lock', yarnClassic([real, ['bcryptjs@file:./local', '1.0.0']])],
    'modern alias': ['yarn.lock', yarnModern([['bcryptjs', '2.4.3'], ['other', '1.0.0', 'bcryptjs@npm:other@^1.0.0']])],
    'pnpm alias': ['pnpm-lock.yaml', pnpm(['2.4.3'], '      bcryptjs:\n        specifier: npm:other@^1.0.0\n        version: other@1.0.0\n')],
    'pnpm link': ['pnpm-lock.yaml', pnpm(['2.4.3'], '      bcryptjs:\n        specifier: workspace:*\n        version: link:../local\n')],
    'bun alias': ['bun.lock', bun([['bcryptjs', 'other@1.0.0'], ['x/bcryptjs', 'bcryptjs@2.4.3']])]
  };
  for (const [name, [file, content]] of Object.entries(cases)) await expectState({ [file]: content }, 'unverified', name);
  await expectState({ 'bun.lock': bun([['bcryptjs', 'bcryptjs@2.4.3'], ['@scope/bcryptjs', '@scope/bcryptjs@1.0.0']]) }, 'verified', 'scoped name is another package');
});

test('the restricted profile caps the lockfile and keeps the rest of the scan', async () => {
  const lock = JSON.stringify(installed(['bcryptjs', '2.4.3'])) + ' '.repeat(2 * 1024 * 1024);
  await project({ 'package.json': manifest, 'index.js': use(), 'package-lock.json': lock }, async root => {
    assert.deepEqual(state(await scan(root)), ['verified']);
    const restricted = await scanRestricted(await openScope(root));
    assert.deepEqual(restricted.semanticSkipped, [unverified]);
    assert.deepEqual(restricted.skipped, []);
  });
});

test('the restricted profile refuses a hard linked lockfile', async () => {
  await project({ 'package.json': manifest, 'index.js': use(), 'other/lock.txt': installed(['bcryptjs', '2.4.3']) }, async root => {
    await link(join(root, 'other/lock.txt'), join(root, 'package-lock.json'));
    assert.deepEqual(state(await scanRestricted(await openScope(root))), ['unverified']);
  });
});

test('a file that already has an earlier reason keeps one entry with both libraries', async () => {
  await project({ 'package.json': manifest,
    'index.js': "require('argon2'); const b = require('bcryptjs'); b.hash(v, 1); require(name);" }, async root => {
    assert.deepEqual((await scan(root)).semanticSkipped,
      [{ file: 'index.js', reason: 'crypto-acquisition-unresolved', libraries: ['argon2', 'bcryptjs'] }]);
  });
});

test('nothing is read when no adapter operation exists', async () => {
  const untouchable = new Proxy({}, { get() { throw new Error('read attempted'); } });
  const operations = [{ library: 'jose', file: 'a.js' }];
  await verifyAdapterVersions({ scope: untouchable, operations, semanticSkipped: [], sources: untouchable });
  assert.equal(operations.length, 1);
});

test('a file that only calls auxiliaries still has its version checked', async () => {
  const files = lock => ({ 'package.json': manifest, 'index.js': "require('bcryptjs').getRounds(stored);", ...lock });
  for (const [lock, expected] of [
    [{ 'package-lock.json': installed(['bcryptjs', '2.4.3']) }, []],
    [{ 'package-lock.json': installed(['bcryptjs', '9.0.0']) }, [unsupported]],
    [{}, [unverified]]
  ]) {
    await project(files(lock), async root => {
      for (const result of await both(root)) {
        assert.deepEqual(result.operations, []);
        assert.deepEqual(result.semanticSkipped, expected);
        assert.deepEqual(Object.keys(result).filter(key => /adapter/i.test(key)), []);
      }
    });
  }
  await project({ 'package.json': manifest, 'index.ts': "import type b from 'bcryptjs';" }, async root => {
    assert.deepEqual((await scan(root)).semanticSkipped, []);
  });
});
