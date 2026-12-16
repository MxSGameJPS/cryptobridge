import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const names = ['cryptobridge-research', 'cryptobridge-runtime-research'];
const hash = (algorithm, bytes) => createHash(algorithm).update(bytes).digest('hex');
const sha256 = /^[a-f0-9]{64}$/;
const version = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const revision = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const maxArchive = 64 * 1024 * 1024;
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function exactKeys(value, keys) {
  assert.ok(value && typeof value === 'object' && !Array.isArray(value));
  assert.deepEqual(Object.keys(value).sort(), [...keys].sort());
}
function parsePublicKey(input) {
  assert.ok(typeof input === 'string' || Buffer.isBuffer(input), 'Expected public SPKI PEM');
  const bytes = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  assert.ok(bytes.length > 0 && bytes.length <= 4096, 'Invalid public key size');
  const pem = decoder.decode(bytes).replaceAll('\r\n', '\n');
  assert.ok(pem.startsWith('-----BEGIN PUBLIC KEY-----\n'), 'Expected public SPKI PEM');
  const key = createPublicKey(pem);
  assert.equal(key.asymmetricKeyType, 'ed25519');
  const canonical = key.export({ type: 'spki', format: 'pem' });
  assert.ok(pem === canonical || pem + '\n' === canonical, 'Noncanonical public SPKI PEM');
  return key;
}
export function publicKeyFingerprint(publicKeyPem) {
  return hash('sha256', parsePublicKey(publicKeyPem).export({ type: 'spki', format: 'der' }));
}
export function verifyReleaseManifest(bytes, signature, publicKeyPem, expected, readArchive) {
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 16384);
  assert.ok(Buffer.isBuffer(signature) && signature.length === 64);
  assert.match(expected.fingerprint, sha256);
  assert.match(expected.revision, revision);
  exactKeys(expected.versions, names);
  for (const name of names) assert.match(expected.versions[name], version);
  const key = parsePublicKey(publicKeyPem);
  assert.equal(hash('sha256', key.export({ type: 'spki', format: 'der' })), expected.fingerprint, 'Unexpected signing identity');
  assert.ok(verify(null, bytes, key, signature), 'Invalid signature');
  const manifest = JSON.parse(decoder.decode(bytes));
  assert.equal(bytes.toString('utf8'), JSON.stringify(manifest, null, 2) + '\n', 'Noncanonical manifest');
  exactKeys(manifest, ['schemaVersion', 'status', 'revision', 'packages']);
  assert.equal(manifest.schemaVersion, '1.0');
  assert.equal(manifest.status, 'private-preview');
  assert.match(manifest.revision, revision);
  assert.equal(manifest.revision, expected.revision);
  assert.ok(Array.isArray(manifest.packages) && manifest.packages.length === names.length);
  for (const [i, name] of names.entries()) {
    const item = manifest.packages[i];
    exactKeys(item, ['name', 'version', 'filename', 'size', 'sha256', 'sha512']);
    assert.equal(item.name, name);
    assert.match(item.version, version);
    assert.equal(item.version, expected.versions[name]);
    assert.equal(item.filename, name + '-' + item.version + '.tgz');
    assert.ok(Number.isSafeInteger(item.size) && item.size > 0 && item.size <= maxArchive);
    assert.match(item.sha256, sha256);
    assert.match(item.sha512, /^[a-f0-9]{128}$/);
  }
  for (const item of manifest.packages) {
    const archive = readArchive(item.filename);
    assert.ok(Buffer.isBuffer(archive) && archive.length === item.size, 'Archive size mismatch');
    assert.equal(hash('sha256', archive), item.sha256, 'Archive SHA-256 mismatch');
    assert.equal(hash('sha512', archive), item.sha512, 'Archive SHA-512 mismatch');
  }
  return { status: 'verified-private-preview', revision: manifest.revision, fingerprint: expected.fingerprint, packages: manifest.packages.map(item => item.filename), publicationAuthorized: false };
}
function sameFile(a, b) {
  return b.isFile() && ['dev', 'ino', 'mode', 'size', 'mtimeNs', 'ctimeNs'].every(field => a[field] === b[field]);
}
export function boundedRead(path, limit) {
  assert.ok(Number.isSafeInteger(limit) && limit > 0 && limit <= maxArchive);
  const before = lstatSync(path, { bigint: true });
  assert.ok(before.isFile() && before.size <= BigInt(limit), 'Unsupported file or size limit');
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const opened = fstatSync(fd, { bigint: true });
    assert.ok(sameFile(before, opened), 'File changed before read');
    const bytes = Buffer.alloc(Number(opened.size));
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, offset);
      assert.ok(count > 0, 'File shortened during read');
      offset += count;
    }
    assert.equal(readSync(fd, Buffer.alloc(1), 0, 1, offset), 0, 'File grew during read');
    assert.ok(sameFile(opened, fstatSync(fd, { bigint: true })) && sameFile(opened, lstatSync(path, { bigint: true })), 'File changed during read');
    return bytes;
  } finally { closeSync(fd); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    assert.equal(process.argv.length, 9, 'Expected manifest signature public-key fingerprint revision toolkit-version runtime-version');
    const [manifest, signature, key, fingerprint, commit, toolkitVersion, runtimeVersion] = process.argv.slice(2);
    const root = resolve(manifest, '..');
    const expected = { fingerprint, revision: commit, versions: { [names[0]]: toolkitVersion, [names[1]]: runtimeVersion } };
    console.log(JSON.stringify(verifyReleaseManifest(boundedRead(manifest, 16384), boundedRead(signature, 64), boundedRead(key, 4096), expected, filename => boundedRead(join(root, filename), maxArchive)), null, 2));
  } catch { console.error('Private preview verification failed'); process.exitCode = 1; }
}
