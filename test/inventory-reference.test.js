import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { inventory } from '../packages/inventory/index.js';

test('inventory recognizes all four Noble packages in the pinned PQ reference lockfile', async () => {
  const root = fileURLToPath(new URL('../reference/pq/', import.meta.url));
  const result = await inventory(root);
  assert.deepEqual(result.warnings, []);
  assert.deepEqual(result.lockfiles, [{ file: 'package-lock.json', status: 'parsed' }]);
  assert.deepEqual(result.resolved.map(({ name, version }) => [name, version]), [
    ['@noble/ciphers', '2.4.0'],
    ['@noble/curves', '2.4.0'],
    ['@noble/hashes', '2.4.0'],
    ['@noble/post-quantum', '0.7.1']
  ]);
  assert.ok(result.graph.traces.every(item => item.reachable));
  assert.deepEqual(result.graph.traces.find(item => item.location === 'node_modules/@noble/ciphers').path,
    ['', 'node_modules/@noble/post-quantum', 'node_modules/@noble/ciphers']);
});
