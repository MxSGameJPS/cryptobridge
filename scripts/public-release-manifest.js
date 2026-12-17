import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { boundedRead, publicKeyFingerprint } from './verify-release-manifest.js';

const fingerprint = '67adabb82e3f8f0044de076ddce1e1dd876f694b6b0d8450b5f1d9da7b4829aa';
const manifest = {
  "schemaVersion": "1.0",
  "status": "retrospective-public-release",
  "releaseDate": "2026-12-14",
  "sourceRevision": "e7aa739f7dd1750f42379c367d3de7252aa8dbbb",
  "sourceScope": "Original private CI source; the public archives were transformed separately before authorized publication.",
  "registry": "https://registry.npmjs.org",
  "packages": [
    {
      "name": "cryptobridge-research",
      "version": "0.1.0",
      "filename": "cryptobridge-research-0.1.0.tgz",
      "size": 226094,
      "sha256": "10dcc13c5333e20231c51746f19952c7ffd350fb8be26089a2785407ec0ce380",
      "sha512Integrity": "sha512-mglZAcfgJQuoDB/KxbbxzksHGvRmg7N9hSOQeBaBI0lKPyrt2d8oTJnH84nUotMSh+6RccYDvTlG6/ENDECC+Q=="
    },
    {
      "name": "cryptobridge-runtime-research",
      "version": "0.1.0",
      "filename": "cryptobridge-runtime-research-0.1.0.tgz",
      "size": 17688,
      "sha256": "7ac2740e7147ff411b0ec57b04e0d225ace2c8ce13cb6827a7842e08849db0ee",
      "sha512Integrity": "sha512-8UZbQW/G36ZT+AiLHm9HN1OM4cc+ZwrGsBugr2Cl7anouZSYJZuAEYuRuLQ+I425dJQMWH+9Rj19kbsfmLjmYQ=="
    }
  ]
};
const hash = (algorithm, bytes, encoding) => createHash(algorithm).update(bytes).digest(encoding);
export function checkArchives(packages, readArchive) {
  for (const asset of packages) {
    assert.match(asset.filename, /^[a-z0-9][a-z0-9.-]+\.tgz$/);
    const bytes = readArchive(asset.filename);
    assert.ok(Buffer.isBuffer(bytes) && bytes.length === asset.size, 'Archive size mismatch');
    assert.equal(hash('sha256', bytes, 'hex'), asset.sha256, 'Archive SHA-256 mismatch');
    assert.equal('sha512-' + hash('sha512', bytes, 'base64'), asset.sha512Integrity, 'Archive SHA-512 mismatch');
  }
}
export function verifySignedBytes(bytes, signature, pem, expectedFingerprint, expectedBytes) {
  assert.ok(Buffer.isBuffer(bytes) && Buffer.isBuffer(expectedBytes) && bytes.equals(expectedBytes), 'Unexpected manifest bytes');
  assert.ok(Buffer.isBuffer(signature) && signature.length === 64, 'Invalid signature size');
  assert.match(expectedFingerprint, /^[a-f0-9]{64}$/);
  assert.equal(publicKeyFingerprint(pem), expectedFingerprint, 'Unexpected signing identity');
  const key = createPublicKey(pem);
  assert.ok(verify(null, bytes, key, signature), 'Invalid signature');
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const [mode, directory] = process.argv.slice(2);
    assert.equal(process.argv.length, 4);
    assert.ok(['prepare', 'verify'].includes(mode) && directory);
    const root = resolve(directory);
    const expectedBytes = Buffer.from(JSON.stringify(manifest, null, 2) + '\n');
    const read = name => boundedRead(join(root, name), 64 * 1024 * 1024);
    if (mode === 'verify') {
      verifySignedBytes(boundedRead(join(root, 'public-release-manifest.json'), 16384),
        boundedRead(join(root, 'public-release-manifest.sig'), 64),
        boundedRead(join(root, 'maintainer-public.pem'), 4096), fingerprint, expectedBytes);
    }
    checkArchives(manifest.packages, read);
    if (mode === 'prepare') process.stdout.write(expectedBytes);
    else console.log(JSON.stringify({status:'verified-retrospective-public-release', fingerprint, sourceRevision:manifest.sourceRevision, publicationAuthorized:false}, null, 2));
  } catch (error) {
    console.error('Public archive verification failed:', error.message);
    process.exitCode = 1;
  }
}
