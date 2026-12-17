import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

export const expectedModernLockSha256 = 'ffa1747c0c89de74576e7d742c10104c7f19e434bc44a393d3bda83d757fe8e6';

export function verifyModernSdkLock(bytes, manifest) {
  assert.ok(Buffer.isBuffer(bytes));
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  assert.equal(sha256, expectedModernLockSha256, 'Modern SDK reference lock digest mismatch');
  const lock = JSON.parse(bytes);
  assert.equal(lock.lockfileVersion, 3);
  assert.equal(lock.name, manifest.name);
  assert.equal(lock.version, manifest.version);
  assert.equal(manifest.private, true);
  assert.deepEqual(manifest.dependencies, { '@modelcontextprotocol/client': '2.4.0' });
  assert.deepEqual(lock.packages[''].dependencies, manifest.dependencies);
  assert.equal(lock.packages['node_modules/@modelcontextprotocol/client'].version, '2.4.0');
  const entries = Object.entries(lock.packages).filter(([name]) => name !== '');
  assert.equal(entries.length, 13);
  for (const [name, entry] of entries) {
    assert.ok(name.startsWith('node_modules/'));
    assert.equal(typeof entry.version, 'string');
    const url = new URL(entry.resolved);
    assert.equal(url.origin, 'https://registry.npmjs.org');
    assert.equal(url.username + url.password + url.search + url.hash, '');
    assert.match(entry.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/);
    assert.ok(!entry.link && !entry.hasInstallScript);
  }
  return { sha256, packageCount: entries.length };
}
