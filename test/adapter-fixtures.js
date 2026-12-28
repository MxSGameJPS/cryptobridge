// SPDX-FileCopyrightText: 2026 Saulo Pavanello
// SPDX-License-Identifier: Apache-2.0

import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { openScope } from '../packages/core/read-source.js';
import { scan, scanRestricted } from '../packages/scanner/scan.js';

export async function project(files, run) {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-adapter-'));
  try {
    for (const [name, content] of Object.entries(files)) {
      await mkdir(dirname(join(root, name)), { recursive: true });
      await writeFile(join(root, name), typeof content === 'string' ? content : JSON.stringify(content));
    }
    return await run(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

export const both = async root => [await scan(root), await scanRestricted(await openScope(root))];

export const use = (library = 'bcryptjs') => `const b = require('${library}'); b.hash(value, 10);`;

export const npmLock = (packages, root = {}) => ({ lockfileVersion: 3, packages: { '': root, ...packages } });

export const installed = (...entries) => npmLock(Object.fromEntries(
  entries.map(([name, version]) => ['node_modules/' + name, { version }])));

export const yarnClassic = entries => '# yarn lockfile v1\n\n' + entries.map(([selector, version]) =>
  `"${selector}":\n  version "${version}"\n`).join('\n');

export const yarnModern = entries => '__metadata:\n  version: 8\n  cacheKey: 10\n\n' + entries.map(([name, version, selector]) =>
  `"${selector ?? name + '@npm:^' + version}":\n  version: ${version}\n  resolution: "${name}@npm:${version}"\n  languageName: node\n  linkType: hard\n`).join('\n');

export const pnpm = (versions, importer) => "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n" +
  (importer ?? `      bcryptjs:\n        specifier: ^${versions[0]}\n        version: ${versions[0]}\n`) +
  '\npackages:\n\n' + versions.map(version => `  bcryptjs@${version}:\n    resolution: {integrity: sha512-x}\n`).join('\n');

export const bun = entries => ({ lockfileVersion: 1, packages: Object.fromEntries(
  entries.map(([key, resolution]) => [key, [resolution, '', {}, 'sha512-x']])) });
