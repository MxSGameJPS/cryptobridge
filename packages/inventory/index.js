import { join } from 'node:path';
import { readSource } from '../core/read-source.js';

const known = new Set([
  'jose', 'jsonwebtoken', 'node-forge', 'crypto-js', 'elliptic',
  '@noble/curves', '@noble/post-quantum', '@noble/hashes',
  'libsodium-wrappers', 'bcrypt', 'argon2'
]);

function safeRange(value) {
  return typeof value === 'string' && /^[0-9v.*^~<>=| +\-]{1,100}$/.test(value)
    ? value : '[non-semver specification omitted]';
}

export async function inventory(root) {
  const result = { dependencies: [], resolved: [], warnings: [] };
  try {
    const manifest = JSON.parse(await readSource(join(root, 'package.json'), 1024 * 1024));
    for (const section of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
      for (const [name, range] of Object.entries(manifest[section] ?? {})) {
        if (known.has(name)) result.dependencies.push({ name, range: safeRange(range), section, status: 'review-usage' });
      }
    }
  } catch (error) {
    result.warnings.push(error.code === 'ENOENT' ? 'No root package.json' : 'Root package.json could not be read or parsed');
  }

  try {
    const lock = JSON.parse(await readSource(join(root, 'package-lock.json'), 8 * 1024 * 1024));
    if (![2, 3].includes(lock.lockfileVersion) || !lock.packages || typeof lock.packages !== 'object') {
      result.warnings.push('Unsupported npm lockfile format');
      return result;
    }
    for (const [location, metadata] of Object.entries(lock.packages)) {
      const index = location.lastIndexOf('node_modules/');
      if (index === -1) continue;
      const name = location.slice(index + 'node_modules/'.length);
      if (!known.has(name) || metadata?.link) continue;
      result.resolved.push({
        name,
        version: safeRange(metadata?.version),
        location,
        status: 'review-usage'
      });
    }
    result.resolved.sort((a, b) => a.location < b.location ? -1 : a.location > b.location ? 1 : 0);
  } catch (error) {
    if (error.code !== 'ENOENT') result.warnings.push('npm lockfile could not be read or parsed');
  }

  return result;
}
