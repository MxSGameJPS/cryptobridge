import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));

// EN: The launcher holds no analysis code; it starts the exact Toolkit version it was built with.
// ES: El lanzador no contiene código de análisis; inicia la versión exacta del Toolkit con la que se creó.
// PT: O lançador não contém código de análise; ele inicia a versão exata do Toolkit com que foi criado.
export async function buildLauncherPackage(destination) {
  const full = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
  const manifest = {
    name: 'cryptobridge',
    version: full.version,
    private: true,
    type: 'module',
    engines: full.engines,
    license: full.license,
    author: full.author,
    description: 'Short command for cryptobridge-research: finds cryptography in JavaScript and Node.js projects and writes an HTML report. Research Preview.',
    homepage: full.homepage,
    bugs: full.bugs,
    keywords: full.keywords,
    repository: full.repository,
    bin: { cryptobridge: './cryptobridge.js' },
    dependencies: { [full.name]: full.version },
    files: ['cryptobridge.js', 'README.md', 'LICENSE', 'NOTICE']
  };
  await mkdir(destination);
  for (const file of ['LICENSE', 'NOTICE']) await copyFile(join(root, file), join(destination, file));
  await writeFile(join(destination, 'cryptobridge.js'), [
    '#!/usr/bin/env node',
    "await import(new URL('./packages/cli/index.js?launcher', import.meta.resolve('" + full.name + "')).href);",
    ''
  ].join('\n'));
  await writeFile(join(destination, 'README.md'), [
    '# CryptoBridge',
    '',
    'Finds the cryptography used in a JavaScript or Node.js project and writes a self-contained HTML report.',
    '',
    '```bash',
    'npx cryptobridge',
    '```',
    '',
    'Run it in the project folder. It reads the source without changing or running it, and ends with a link to `cryptobridge-report.html`. `npx cryptobridge --help` lists the other commands. Node.js 22 or newer.',
    '',
    'This package only starts [cryptobridge-research](https://www.npmjs.com/package/cryptobridge-research) ' + full.version + ', which contains the tool, its API and its documentation. Both provide the `cryptobridge` command, so install only one of them globally.',
    '',
    'Research Preview: no independent security audit. The report is an inventory, not a security verdict, and lists what could not be read.',
    '',
    'Apache-2.0. Saulo Pavanello — Founder and maintainer.',
    ''
  ].join('\n'));
  await writeFile(join(destination, 'package.json'), JSON.stringify(manifest, null, 2) + '\n');
  return manifest;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (process.argv.length !== 3) throw new Error('Usage: node scripts/launcher-package.js <new-directory>');
  const manifest = await buildLauncherPackage(resolve(process.argv[2]));
  console.log(manifest.name + '@' + manifest.version);
}
