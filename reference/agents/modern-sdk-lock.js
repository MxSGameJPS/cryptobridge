import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';

const bytes = await readFile(process.argv[2]);
const lock = JSON.parse(bytes);
assert.equal(lock.lockfileVersion, 3);
assert.equal(lock.name, 'cryptobridge-mcp-modern-reference');
assert.equal(lock.version, '0.0.0');
assert.deepEqual(lock.packages[''].dependencies, { '@modelcontextprotocol/client': '2.4.0' });
assert.equal(lock.packages['node_modules/@modelcontextprotocol/client'].version, '2.4.0');
const entries = Object.entries(lock.packages).filter(([name]) => name !== '');
assert.ok(entries.length > 0 && entries.length <= 256);
for (const [name, entry] of entries) {
  assert.ok(name.startsWith('node_modules/'));
  assert.equal(typeof entry.version, 'string');
  const url = new URL(entry.resolved);
  assert.equal(url.origin, 'https://registry.npmjs.org');
  assert.equal(url.username + url.password + url.search + url.hash, '');
  assert.match(entry.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/);
  assert.ok(!entry.link && !entry.hasInstallScript);
}
console.log(JSON.stringify({ sha256: createHash('sha256').update(bytes).digest('hex'), packageCount: entries.length }));
