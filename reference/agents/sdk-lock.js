import { createHash } from 'node:crypto';

export const expectedLockSha256 = 'fdbccafbc03a063bf9ea93ff86bf03d87a249002c6b2bbbe2a58f4592f37eea7';

export function verifySdkLock(bytes, manifest) {
  if (!Buffer.isBuffer(bytes)) throw new TypeError('Expected SDK lock bytes');
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  if (sha256 !== expectedLockSha256) throw new Error('SDK reference lock digest mismatch');
  const lock = JSON.parse(bytes.toString('utf8'));
  if (lock.lockfileVersion !== 3 || lock.name !== manifest.name ||
      lock.version !== manifest.version || manifest.private !== true ||
      Object.keys(manifest.dependencies).length !== 1 ||
      manifest.dependencies['@modelcontextprotocol/sdk'] !== '1.25.3' ||
      JSON.stringify(lock.packages[''].dependencies) !== JSON.stringify(manifest.dependencies)) {
    throw new Error('SDK reference manifest mismatch');
  }
  const entries = Object.entries(lock.packages).filter(([name]) => name !== '');
  if (entries.length !== 94 || lock.packages['node_modules/@modelcontextprotocol/sdk']?.version !== '1.25.3') {
    throw new Error('Unexpected SDK reference dependency graph');
  }
  for (const [name, entry] of entries) {
    if (!name.startsWith('node_modules/') || typeof entry.version !== 'string' ||
        typeof entry.resolved !== 'string' || !entry.resolved.startsWith('https://registry.npmjs.org/') ||
        typeof entry.integrity !== 'string' || !/^sha512-[A-Za-z0-9+/]{86}==$/.test(entry.integrity) ||
        entry.link || entry.hasInstallScript) {
      throw new Error('Unexpected SDK reference dependency metadata');
    }
  }
  return { sha256, packageCount: entries.length, sdkVersion: '1.25.3' };
}
