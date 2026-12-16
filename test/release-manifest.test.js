import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { publicKeyFingerprint, verifyReleaseManifest } from '../scripts/verify-release-manifest.js';

const names = ['cryptobridge-research', 'cryptobridge-runtime-research'];
const versions = { [names[0]]: '0.1.1', [names[1]]: '0.1.0' };
const revision = 'a'.repeat(40);
const pair = generateKeyPairSync('ed25519');
const pem = pair.publicKey.export({ type: 'spki', format: 'pem' });
const expected = { fingerprint: publicKeyFingerprint(pem), revision, versions };
const archives = new Map();
const hash = (algorithm, bytes) => createHash(algorithm).update(bytes).digest('hex');
const manifest = { schemaVersion: '1.0', status: 'private-preview', revision, packages: names.map(name => {
  const filename = name + '-' + versions[name] + '.tgz';
  const bytes = Buffer.from('synthetic archive ' + name);
  archives.set(filename, bytes);
  return { name, version: versions[name], filename, size: bytes.length, sha256: hash('sha256', bytes), sha512: hash('sha512', bytes) };
}) };
const encode = value => Buffer.from(JSON.stringify(value, null, 2) + '\n');
const signature = bytes => sign(null, bytes, pair.privateKey);
const verify = (value = manifest, context = expected, read = filename => archives.get(filename), key = pem) => {
  const bytes = encode(value);
  return verifyReleaseManifest(bytes, signature(bytes), key, context, read);
};
test('verifies exact bytes and explicitly trusted test identity', () => {
  assert.equal(verify().status, 'verified-private-preview');
  assert.equal(verify().publicationAuthorized, false);
});
test('rejects altered bytes and signatures before reading archives', () => {
  const bytes = encode(manifest);
  const sig = signature(bytes);
  const read = () => assert.fail('archive read before authentication');
  assert.throws(() => verifyReleaseManifest(Buffer.concat([bytes, Buffer.from(' ')]), sig, pem, expected, read), /Invalid signature/);
  sig[0] ^= 1;
  assert.throws(() => verifyReleaseManifest(bytes, sig, pem, expected, read), /Invalid signature/);
});
test('rejects an otherwise valid signature with an unexpected identity', () => {
  const other = generateKeyPairSync('ed25519');
  const bytes = encode(manifest);
  assert.throws(() => verifyReleaseManifest(bytes, sign(null, bytes, other.privateKey), other.publicKey.export({ type: 'spki', format: 'pem' }), expected, () => assert.fail()), /Unexpected signing identity/);
});
test('rejects revision, version and release-status substitution', () => {
  assert.throws(() => verify(manifest, { ...expected, revision: 'b'.repeat(40) }));
  assert.throws(() => verify(manifest, { ...expected, versions: { ...versions, [names[0]]: '0.1.2' } }));
  assert.throws(() => verify({ ...manifest, status: 'published' }));
});
test('rejects missing, duplicate, reordered and traversal filenames', () => {
  for (const packages of [[], [manifest.packages[0], manifest.packages[0]], [...manifest.packages].reverse(), [{ ...manifest.packages[0], filename: '../escape.tgz' }, manifest.packages[1]]]) assert.throws(() => verify({ ...manifest, packages }));
});
test('rejects missing and modified archive bytes', () => {
  assert.throws(() => verify(manifest, expected, () => undefined), /size mismatch/);
  assert.throws(() => verify(manifest, expected, filename => { const bytes = Buffer.from(archives.get(filename)); bytes[0] ^= 1; return bytes; }), /SHA-256 mismatch/);
  const changed = structuredClone(manifest);
  changed.packages[0].sha512 = '0'.repeat(128);
  assert.throws(() => verify(changed), /SHA-512 mismatch/);
});
test('rejects signed ambiguous JSON and unexpected fields', () => {
  const bytes = Buffer.from(JSON.stringify(manifest));
  assert.throws(() => verifyReleaseManifest(bytes, signature(bytes), pem, expected, () => assert.fail()), /Noncanonical/);
  assert.throws(() => verify({ ...manifest, extra: true }));
});
