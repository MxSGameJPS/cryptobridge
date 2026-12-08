import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const installedRoot = fileURLToPath(new URL('../../', import.meta.url));

export async function scannerBuild(root = installedRoot, parserVersion = ts.version) {
  const files = ['package.json'];
  async function collect(directory) {
    const entries = await readdir(join(root, directory), { withFileTypes: true });
    for (const entry of entries) {
      const path = directory + '/' + entry.name;
      if (entry.isSymbolicLink()) throw new Error('Unexpected linked scanner build entry');
      if (entry.isDirectory()) await collect(path);
      else if (entry.isFile() && /\.(?:js|mjs|cjs)$/.test(entry.name)) files.push(path);
    }
  }
  await collect('packages');
  const hash = createHash('sha256');
  hash.update(JSON.stringify(['cryptobridge-scanner-build-v1', parserVersion]) + '\n');
  for (const file of files.sort()) {
    const digest = createHash('sha256').update(await readFile(join(root, file))).digest('hex');
    hash.update(JSON.stringify([file, digest]) + '\n');
  }
  return hash.digest('hex');
}
