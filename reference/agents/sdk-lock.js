import { createHash } from 'node:crypto';

export const expectedLockSha256 = '480796d190defc3317273da8ae52628dc772263a3088a5c6ad61c4a8dcf2ce45';

export function verifySdkLock(bytes, manifest) {
  if (!Buffer.isBuffer(bytes)) throw new TypeError('Expected SDK lock bytes');
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  if (sha256 !== expectedLockSha256) throw new Error('SDK reference lock digest mismatch');
  const lock = JSON.parse(bytes.toString('utf8'));
  if (lock.lockfileVersion !== 3 || lock.name !== manifest.name ||
      lock.version !== manifest.version || manifest.private !== true ||
      Object.keys(manifest.dependencies).length !== 1 ||
      manifest.dependencies['@modelcontextprotocol/sdk'] !== '1.32.2' ||
      JSON.stringify(lock.packages[''].dependencies) !== JSON.stringify(manifest.dependencies)) {
    throw new Error('SDK reference manifest mismatch');
  }
  const entries = Object.entries(lock.packages).filter(([name]) => name !== '');
  if (entries.length !== 95 || lock.packages['node_modules/@modelcontextprotocol/sdk']?.version !== '1.32.2') {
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
  return { sha256, packageCount: entries.length, sdkVersion: '1.32.2' };
}
