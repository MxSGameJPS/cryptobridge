import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { verifyPreviewProvenance } from '../scripts/preview-provenance.js';

const sourceLock = JSON.parse(await readFile(new URL('../package-lock.json', import.meta.url), 'utf8'));
const toolkit = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
const parser = 'node_modules/typescript';
const local = 'node_modules/cryptobridge-research';
function fixture() {
  const archive = Buffer.from('synthetic archive bytes');
  const expected = sourceLock.packages[parser];
  return { sourceLock: structuredClone(sourceLock), toolkit: structuredClone(toolkit), archive,
    typescript: { name: 'typescript', version: expected.version, license: expected.license },
    consumerLock: { packages: { '': {}, [parser]: structuredClone(expected),
      [local]: { version: toolkit.version, dependencies: { ...toolkit.dependencies },
        integrity: 'sha512-' + createHash('sha512').update(archive).digest('base64') } } } };
}

test('preview provenance binds the archive and exact dependency lock without granting authorization', () => {
  const value = fixture();
  const result = verifyPreviewProvenance(value);
  assert.equal(result.status, 'verified-lock-consistency');
  assert.equal(result.package.archiveSha256, createHash('sha256').update(value.archive).digest('hex'));
  assert.equal(result.dependencies[0].integrity, sourceLock.packages[parser].integrity);
  assert.equal(result.installedFilesAttested, false);
  assert.equal(result.independentSignatureVerified, false);
  assert.equal(result.publicationAuthorized, false);
});

test('preview provenance rejects altered archive, graph, dependency integrity and license', () => {
  for (const change of [
    x => { x.archive = Buffer.from('different archive'); },
    x => { x.consumerLock.packages[parser].integrity = 'sha512-other'; },
    x => { x.consumerLock.packages[parser].resolved = 'https://example.invalid/parser.tgz'; },
    x => { x.consumerLock.packages[parser].version = '0.0.0'; },
    x => { x.consumerLock.packages['node_modules/extra'] = {}; },
    x => { x.typescript.license = 'unknown'; },
    x => { x.typescript.version = '0.0.0'; },
    x => { x.toolkit.private = false; },
    x => { x.toolkit.publishConfig = {}; },
    x => { x.toolkit.dependencies.typescript = '*'; }
  ]) {
    const value = fixture();
    change(value);
    assert.throws(() => verifyPreviewProvenance(value));
  }
});
