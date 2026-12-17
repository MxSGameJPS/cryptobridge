import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, access, mkdir, copyFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { buildRuntimePackage, runtimeVersion } from '../scripts/runtime-package.js';

test('runtime preview contains shared implementation and no package dependencies', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'cryptobridge-runtime-'));
  const target = join(temp, 'package');
  try {
    const manifest = await buildRuntimePackage(target);
    assert.equal(manifest.version, runtimeVersion);
    assert.equal(manifest.private, true);
    assert.equal(manifest.publishConfig, undefined);
    const generated = JSON.parse(await readFile(join(target, 'package.json'), 'utf8'));
    assert.equal(generated.private, true);
    assert.equal(generated.publishConfig, undefined);
    assert.equal(manifest.license, 'Apache-2.0');
    assert.equal(manifest.author, 'Saulo Pavanello');
    assert.equal(manifest.homepage, 'https://github.com/MxSGameJPS/CryptoBridge#readme');
    assert.equal(manifest.bugs.url, 'https://github.com/MxSGameJPS/CryptoBridge/issues');
    assert.match(manifest.description, /Experimental/);
    assert.ok(manifest.files.includes('README.md'));
    const readme = await readFile(join(target, 'README.md'), 'utf8');
    assert.match(readme, /zero external npm dependencies/);
    assert.match(readme, /not a registry release/);
    assert.ok(readme.includes(manifest.name));
    for (const [, href] of readme.matchAll(/\]\(([^)]+)\)/g)) await access(resolve(target, href));
    for (const file of ['LICENSE', 'NOTICE']) {
      assert.deepEqual(await readFile(join(target, file)), await readFile(new URL('../' + file, import.meta.url)));
    }
    assert.equal(manifest.dependencies, undefined);
    assert.equal(manifest.optionalDependencies, undefined);
    assert.equal(manifest.peerDependencies, undefined);
    for (const file of ['packages/bridge/index.js', 'packages/providers/node.js', 'packages/providers/index.js']) {
      assert.deepEqual(await readFile(join(target, file)), await readFile(new URL('../' + file, import.meta.url)));
    }
    const html = await readFile(join(target, 'doc/runtime.html'), 'utf8');
    assert.match(html, /<script defer src="language.js"><\/script>/);
    assert.deepEqual(await readFile(join(target, 'doc/language.js')), await readFile(new URL('../doc/language.js', import.meta.url)));
    for (const [, href] of html.matchAll(/href="([^"]+)"/g)) {
      if (!href.startsWith('#') && !/^[a-z]+:/i.test(href)) await access(resolve(dirname(join(target, 'doc/runtime.html')), href));
    }
    const { createBridge } = await import(pathToFileURL(join(target, 'index.js')).href);
    const bridge = createBridge({ allowedSuites: ['ed25519'] });
    const { privateKey, publicKey } = bridge.generate('ed25519');
    const message = Buffer.from('runtime fixture');
    const signature = bridge.sign('ed25519', privateKey, message);
    assert.equal(bridge.verify('ed25519', publicKey, message, signature), true);
    assert.equal(bridge.verify('ed25519', publicKey, Buffer.from('different'), signature), false);
    await assert.rejects(buildRuntimePackage(target), { code: 'EEXIST' });
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});

test('private Runtime preview retains its own version when the Toolkit is staged at a different version', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'cryptobridge-version-'));
  const stage = join(temp, 'toolkit-stage');
  try {
    await buildRuntimePackage(stage);
    await mkdir(join(stage, 'scripts'));
    await copyFile(new URL('../scripts/runtime-package.js', import.meta.url), join(stage, 'scripts/runtime-package.js'));
    const toolkit = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
    toolkit.version = runtimeVersion === '0.1.1' ? '0.1.2' : '0.1.1';
    await writeFile(join(stage, 'package.json'), JSON.stringify(toolkit));
    const staged = await import(pathToFileURL(join(stage, 'scripts/runtime-package.js')).href);
    const generated = await staged.buildRuntimePackage(join(temp, 'runtime-preview'));
    assert.equal(generated.version, runtimeVersion);
    assert.notEqual(generated.version, toolkit.version);
    assert.equal(generated.private, true);
    assert.equal(generated.publishConfig, undefined);
    assert.equal(generated.dependencies, undefined);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});
