import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { copy } from '../content/copy.js';
import { release, capture, fixture } from '../content/evidence.js';

assert.deepEqual(Object.keys(copy), ['en', 'pt-br', 'es']);
function shape(value) {
  if (Array.isArray(value)) return value.map(shape);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, shape(item)]));
  assert.equal(typeof value, 'string');
  assert.ok(value.trim());
  return 'text';
}
for (const value of Object.values(copy)) assert.deepEqual(shape(value), shape(copy.en));
assert.equal(await readFile(new URL('../public/examples/demo.mjs.txt', import.meta.url), 'utf8'), fixture);
assert.deepEqual(capture.operations.map(item => [item.algorithm, item.status]), [['SHA-256','verify-context'],['MD5','review']]);
assert.equal(capture.cbom.coverage, 'incomplete or unknown');
assert.equal(capture.migration.approvalRequired, true);
assert.equal(release.packages[1].dependencies, 0);
assert.ok(release.packages.every(item => /^[a-f0-9]{64}$/.test(item.sha256)));
console.log('Three complete locale structures, fixture equality, captured evidence and release identities: PASS');
