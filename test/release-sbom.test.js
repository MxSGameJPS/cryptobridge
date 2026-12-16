import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { releaseSbom } from '../scripts/release-sbom.js';

const archive = Buffer.from('synthetic archive');
const expected = { version: '0.1.1', sha256: createHash('sha256').update(archive).digest('hex'), integrity: 'sha512-' + createHash('sha512').update(archive).digest('base64') };
const revision = 'a'.repeat(40);
const toolkit = { name: 'cryptobridge-research', version: '0.1.1', private: true, license: 'Apache-2.0', dependencies: { typescript: '5.8.3' } };
const runtime = { ...toolkit, name: 'cryptobridge-runtime-research', dependencies: {} };
const lock = { lockfileVersion: 3, packages: { '': { ...toolkit }, 'node_modules/typescript': { version: '5.8.3', resolved: 'https://registry.npmjs.org/typescript/-/typescript-5.8.3.tgz', integrity: expected.integrity, license: 'Apache-2.0' } } };

test('records toolkit dependency and its locked archive hash', () => {
  const bom = releaseSbom(toolkit, archive, lock, expected, revision);
  assert.equal(bom.components.length, 1);
  assert.equal(bom.components[0].name, 'typescript');
  assert.deepEqual(bom.dependencies[0].dependsOn, ['pkg:npm/typescript@5.8.3']);
  assert.equal(bom.metadata.component.hashes[0].content, expected.sha256);
});
test('runtime has explicit empty dependency graph', () => {
  const bom = releaseSbom(runtime, archive, lock, expected, revision);
  assert.deepEqual(bom.components, []);
  assert.deepEqual(bom.dependencies[0].dependsOn, []);
});
test('rejects archive tampering, revision mismatch and nonprivate manifests', () => {
  assert.throws(() => releaseSbom(toolkit, Buffer.from('altered'), lock, expected, revision));
  assert.throws(() => releaseSbom(toolkit, archive, lock, expected, 'main'));
  assert.throws(() => releaseSbom({ ...toolkit, private: false }, archive, lock, expected, revision));
});
test('rejects unexpected dependencies instead of emitting an incomplete graph', () => {
  assert.throws(() => releaseSbom({ ...runtime, dependencies: { unknown: '1.0.0' } }, archive, lock, expected, revision));
  assert.throws(() => releaseSbom({ ...toolkit, optionalDependencies: { unknown: '1.0.0' } }, archive, lock, expected, revision));
  const changed = structuredClone(lock);
  changed.packages['node_modules/typescript'].dependencies = { unknown: '1.0.0' };
  assert.throws(() => releaseSbom(toolkit, archive, changed, expected, revision));
});
test('rejects lock drift and malformed dependency integrity', () => {
  const changed = structuredClone(lock);
  changed.packages['node_modules/typescript'].integrity = 'sha512-invalid';
  assert.throws(() => releaseSbom(toolkit, archive, changed, expected, revision));
  assert.throws(() => releaseSbom({ ...toolkit, version: '0.1.2' }, archive, lock, expected, revision));
});
