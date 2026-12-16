import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, writeFileSync, mkdirSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { boundedRead, publicKeyFingerprint, verifyReleaseManifest } from '../scripts/verify-release-manifest.js';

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
test('accepts only full SHA-1 or SHA-256 object identifiers', () => {
  for (let length = 41; length < 64; length++) {
    const invalid = 'a'.repeat(length);
    assert.throws(() => verify({ ...manifest, revision: invalid }, { ...expected, revision: invalid }));
  }
  const valid = 'a'.repeat(64);
  assert.equal(verify({ ...manifest, revision: valid }, { ...expected, revision: valid }).revision, valid);
});
test('rejects noncanonical versions even when expected versions match', () => {
  const changed = structuredClone(manifest);
  changed.packages[0].version = '00.1.1';
  changed.packages[0].filename = names[0] + '-00.1.1.tgz';
  assert.throws(() => verify(changed, { ...expected, versions: { ...versions, [names[0]]: '00.1.1' } }));
});
test('accepts CRLF public PEM but rejects private keys and extra PEM content', () => {
  assert.equal(publicKeyFingerprint(pem.replaceAll('\n', '\r\n')), expected.fingerprint);
  assert.throws(() => publicKeyFingerprint(pair.privateKey.export({ type: 'pkcs8', format: 'pem' })), /public SPKI PEM/);
  assert.throws(() => publicKeyFingerprint(pem + pem), /Noncanonical/);
});
test('validates every signed package before reading any archive', () => {
  const changed = structuredClone(manifest);
  changed.packages[1].filename = '../escape.tgz';
  let reads = 0;
  assert.throws(() => verify(changed, expected, name => { reads++; return archives.get(name); }));
  assert.equal(reads, 0);
});
test('bounded reader rejects oversize files, directories and invalid limits', () => {
  const dir = mkdtempSync(join(tmpdir(), 'cb-manifest-'));
  try {
    const file = join(dir, 'file');
    writeFileSync(file, 'abc');
    assert.deepEqual(boundedRead(file, 3), Buffer.from('abc'));
    assert.throws(() => boundedRead(file, 2), /size limit/);
    assert.throws(() => boundedRead(dir, 3), /Unsupported file/);
    assert.throws(() => boundedRead(file, Number.MAX_SAFE_INTEGER));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
test('bounded reader rejects a symbolic link', t => {
  const dir = mkdtempSync(join(tmpdir(), 'cb-manifest-'));
  try {
    const file = join(dir, 'file'); const link = join(dir, 'link');
    writeFileSync(file, 'abc');
    try { symlinkSync(file, link, 'file'); } catch (error) { if (process.platform === 'win32' && ['EPERM','EACCES'].includes(error.code)) return t.skip('Windows symlink privilege unavailable'); throw error; }
    assert.throws(() => boundedRead(link, 3), /Unsupported file/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
test('CLI verifies files and rejects tampering without exposing private PEM', () => {
  const dir = mkdtempSync(join(tmpdir(), 'cb-manifest-'));
  try {
    writeFileSync(join(dir, 'manifest.json'), encode(manifest));
    writeFileSync(join(dir, 'manifest.sig'), signature(encode(manifest)));
    writeFileSync(join(dir, 'key.pem'), pem);
    for (const [filename, bytes] of archives) writeFileSync(join(dir, filename), bytes);
    const cli = fileURLToPath(new URL('../scripts/verify-release-manifest.js', import.meta.url));
    const run = () => spawnSync(process.execPath, [cli, join(dir, 'manifest.json'), join(dir, 'manifest.sig'), join(dir, 'key.pem'), expected.fingerprint, revision, ...names.map(n => versions[n])], { encoding: 'utf8', timeout: 10000 });
    const valid = run(); assert.equal(valid.status, 0, valid.stderr); assert.equal(JSON.parse(valid.stdout).publicationAuthorized, false);
    const privatePem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' });
    writeFileSync(join(dir, 'key.pem'), privatePem);
    const invalid = run(); assert.equal(invalid.status, 1); assert.ok(!invalid.stderr.includes('PRIVATE KEY'));
    writeFileSync(join(dir, 'key.pem'), pem);
    writeFileSync(join(dir, manifest.packages[0].filename), 'tampered');
    assert.equal(run().status, 1);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
