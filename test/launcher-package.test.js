import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildLauncherPackage } from '../scripts/launcher-package.js';

const root = fileURLToPath(new URL('../', import.meta.url));

test('the short-name package only starts the Toolkit version it was built with', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'cryptobridge-launcher-'));
  const target = join(temp, 'package');
  try {
    const full = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
    await buildLauncherPackage(target);
    const manifest = JSON.parse(await readFile(join(target, 'package.json'), 'utf8'));
    assert.equal(manifest.name, 'cryptobridge');
    assert.equal(manifest.version, full.version);
    assert.equal(manifest.private, true);
    assert.equal(manifest.publishConfig, undefined);
    assert.equal(manifest.scripts, undefined);
    assert.deepEqual(manifest.dependencies, { 'cryptobridge-research': full.version });
    assert.deepEqual((await readdir(target)).sort(), [...manifest.files, 'package.json'].sort());
    for (const file of ['LICENSE', 'NOTICE']) assert.deepEqual(await readFile(join(target, file)), await readFile(join(root, file)));

    await mkdir(join(target, 'node_modules'));
    await symlink(root, join(target, 'node_modules', 'cryptobridge-research'), 'junction');
    const project = join(temp, 'project');
    await mkdir(project);
    await writeFile(join(project, 'a.js'), "import { createHash } from 'node:crypto';\ncreateHash('md5');\n");
    const run = (script, ...args) => spawnSync(process.execPath, [script, ...args], { cwd: project, encoding: 'utf8' });
    const launcher = join(target, 'cryptobridge.js');
    const direct = join(root, 'packages/cli/index.js');
    for (const args of [['--version'], ['--help'], ['scan', '.'], ['unknown']]) {
      const short = run(launcher, ...args);
      const long = run(direct, ...args);
      assert.equal(short.status, long.status, args[0]);
      assert.equal(short.stderr, long.stderr, args[0]);
      if (args[0] !== 'scan') assert.equal(short.stdout, long.stdout, args[0]);
      else assert.deepEqual(JSON.parse(short.stdout).operations, JSON.parse(long.stdout).operations);
    }

    // EN: Each package must suggest its own update; the other name would collide with the installed command.
    // ES: Cada paquete debe sugerir su propia actualización; el otro nombre chocaría con el comando instalado.
    // PT: Cada pacote deve sugerir a própria atualização; o outro nome entraria em conflito com o comando instalado.
    const short = run(launcher, 'report', '.', '--lang', 'en');
    assert.equal(short.status, 0, short.stderr);
    assert.match(short.stdout, /npm install -g cryptobridge@latest/);
    assert.match(run(direct, 'report', '.', '--lang', 'en').stdout, /npm install -g cryptobridge-research@latest/);
    await assert.rejects(buildLauncherPackage(target), { code: 'EEXIST' });
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});
