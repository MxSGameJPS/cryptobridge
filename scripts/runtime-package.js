import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
// EN: Runtime releases are independent of Toolkit security patches.
// ES: Las versiones del Runtime son independientes de los parches del Toolkit.
// PT: As versões do Runtime são independentes das correções do Toolkit.
export const runtimeVersion = '0.1.0';
const files = [
  'packages/bridge/index.js',
  'packages/bridge/index.d.ts',
  'packages/providers/node.js',
  'packages/providers/node.d.ts',
  'packages/providers/index.js',
  'packages/providers/index.d.ts',
  'doc/runtime.html',
  'doc/styles.css',
  'doc/language.js',
  'SECURITY.md',
  'LICENSE',
  'NOTICE'
];

export async function buildRuntimePackage(destination) {
  const full = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
  const manifest = {
    name: 'cryptobridge-runtime-research',
    version: runtimeVersion,
    private: true,
    type: 'module',
    engines: full.engines,
    license: full.license,
    author: full.author,
    description: 'Experimental dependency-free Node.js runtime for native signature and KEM provider contracts.',
    homepage: full.homepage,
    bugs: full.bugs,
    keywords: ['cryptographic-agility', 'cryptography', 'nodejs', 'signatures', 'post-quantum'],
    repository: full.repository,
    exports: {
      '.': './index.js',
      './bridge': './packages/bridge/index.js',
      './providers/node': './packages/providers/node.js'
    },
    types: './index.d.ts',
    files: ['index.js', 'index.d.ts', 'README.md', ...files]
  };
  await mkdir(destination);
  for (const file of files) {
    const target = join(destination, file);
    await mkdir(dirname(target), { recursive: true });
    if (file === 'doc/runtime.html') {
      const source = await readFile(join(root, file), 'utf8');
      const nav = /<nav aria-label="Documentation">[^]*?<\/nav>/;
      if (!nav.test(source)) throw new Error('Missing Runtime documentation navigation');
      await writeFile(target, source.replace(nav,
        '<nav aria-label="Documentation"><a href="runtime.html">Runtime</a> <a href="../SECURITY.md">Security policy</a> <a href="https://github.com/MxSGameJPS/CryptoBridge/tree/main/doc">Full documentation (online)</a></nav>'));
    } else await copyFile(join(root, file), target);
  }
  await writeFile(join(destination, 'index.js'), [
    "export { createBridge } from './packages/bridge/index.js';",
    "export { nodeProvider } from './packages/providers/node.js';",
    "export { capabilities } from './packages/providers/index.js';",
    ''
  ].join('\n'));
  await writeFile(join(destination, 'index.d.ts'), [
    "export * from './packages/bridge/index.js';",
    "export { nodeProvider } from './packages/providers/node.js';",
    "export { capabilities } from './packages/providers/index.js';",
    "export type { Capabilities, Availability, SuiteCapability } from './packages/providers/index.js';",
    ''
  ].join('\n'));
  await writeFile(join(destination, 'README.md'), [
    '# CryptoBridge Runtime',
    '',
    'Experimental Research Preview ' + manifest.version + '. Standalone Node.js runtime with zero external npm dependencies.',
    '',
    'Native signature and KEM operations depend on the Node.js build. No production assurance, human audit, key custody or complete secure-channel protocol is claimed.',
    '',
    'Node.js 22 and 24 are tested. This private preview is not a registry release.',
    '',
    '```js',
    "import { createBridge } from 'cryptobridge-runtime-research';",
    "const bridge = createBridge({ allowedSuites: ['ed25519'] });",
    "const { privateKey, publicKey } = bridge.generate('ed25519');",
    "const message = Buffer.from('example');",
    "const signature = bridge.sign('ed25519', privateKey, message);",
    "console.log(bridge.verify('ed25519', publicKey, message, signature));",
    '```',
    '',
    'Read [Runtime documentation](doc/runtime.html) and [security guidance](SECURITY.md). The full Toolkit is separate.',
    '',
    'Apache-2.0. Saulo Pavanello — Founder and maintainer.',
    ''
  ].join('\n'));
  await writeFile(join(destination, 'package.json'), JSON.stringify(manifest, null, 2) + '\n');
  return manifest;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (process.argv.length !== 3) throw new Error('Usage: node scripts/runtime-package.js <new-directory>');
  const manifest = await buildRuntimePackage(resolve(process.argv[2]));
  console.log(manifest.name + '@' + manifest.version);
}
