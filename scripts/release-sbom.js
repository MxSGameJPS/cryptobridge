import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { lstatSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const toolkit = 'cryptobridge-research';
const runtime = 'cryptobridge-runtime-research';
const digest = (algorithm, bytes, encoding = 'hex') => createHash(algorithm).update(bytes).digest(encoding);
const ref = (name, version) => 'pkg:npm/' + name + '@' + version;
const versionPattern = /^\d+\.\d+\.\d+$/;
const component = (name, version, license, hashes, properties = []) => ({
  type: 'library', 'bom-ref': ref(name, version), name, version, purl: ref(name, version),
  licenses: [{ license: { id: license } }], hashes, properties,
});

export function releaseSbom(manifest, archive, lock, expected, revision) {
  assert.match(revision, /^[a-f0-9]{40,64}$/);
  assert.ok([toolkit, runtime].includes(manifest.name));
  assert.match(manifest.version, versionPattern);
  assert.equal(manifest.private, true);
  assert.equal(manifest.license, 'Apache-2.0');
  assert.equal(expected.version, manifest.version);
  const sha256 = digest('sha256', archive);
  const sha512 = digest('sha512', archive, 'base64');
  assert.equal(sha256, expected.sha256);
  assert.equal('sha512-' + sha512, expected.integrity);
  for (const field of ['optionalDependencies', 'peerDependencies', 'devDependencies', 'bundleDependencies', 'bundledDependencies']) assert.equal(manifest[field], undefined, 'Unsupported dependency field: ' + field);
  const components = [];
  if (manifest.name === toolkit) {
    assert.equal(lock.lockfileVersion, 3);
    assert.deepEqual(Object.keys(lock.packages).sort(), ['', 'node_modules/typescript']);
    const root = lock.packages[''];
    const parser = lock.packages['node_modules/typescript'];
    assert.equal(root.name, toolkit);
    assert.equal(root.version, manifest.version);
    assert.match(parser.version, versionPattern);
    assert.deepEqual(manifest.dependencies, { typescript: parser.version });
    assert.deepEqual(root.dependencies, manifest.dependencies);
    assert.equal(parser.license, 'Apache-2.0');
    assert.equal(parser.resolved, 'https://registry.npmjs.org/typescript/-/typescript-' + parser.version + '.tgz');
    for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'bundleDependencies', 'bundledDependencies', 'link']) assert.equal(parser[field], undefined);
    assert.match(parser.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/);
    const hash = Buffer.from(parser.integrity.slice(7), 'base64');
    assert.equal(hash.length, 64);
    assert.equal('sha512-' + hash.toString('base64'), parser.integrity);
    components.push(component('typescript', parser.version, parser.license, [{ alg: 'SHA-512', content: hash.toString('hex') }], [
      { name: 'cryptobridge:dependency-evidence', value: 'source-lockfile; dependency archive not verified by this generator' },
      { name: 'cryptobridge:archive-filename', value: 'typescript-' + parser.version + '.tgz' },
    ]));
  } else assert.deepEqual(manifest.dependencies ?? {}, {});
  const root = component(manifest.name, manifest.version, manifest.license, [
    { alg: 'SHA-256', content: sha256 }, { alg: 'SHA-512', content: Buffer.from(sha512, 'base64').toString('hex') },
  ], [
    { name: 'cryptobridge:archive-filename', value: manifest.name + '-' + manifest.version + '.tgz' },
    { name: 'cryptobridge:source-revision', value: revision },
    { name: 'cryptobridge:release-status', value: 'private-preview' },
    { name: 'cryptobridge:inventory-scope', value: 'archive manifest and locked npm dependencies; excludes host, build tools and native providers' },
  ]);
  return { bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: 'urn:uuid:' + randomUUID(), version: 1,
    metadata: { timestamp: new Date().toISOString(), tools: { components: [{ type: 'application', name: 'CryptoBridge release SBOM generator' }] }, component: root },
    components, dependencies: [{ ref: root['bom-ref'], dependsOn: components.map(c => c['bom-ref']) }, ...components.map(c => ({ ref: c['bom-ref'], dependsOn: [] }))] };
}

function main(directory, lockPath, revision) {
  const expected = JSON.parse(readFileSync(join(directory, 'archive-digests.json'), 'utf8'));
  assert.deepEqual(Object.keys(expected).sort(), [toolkit, runtime].sort());
  const lock = JSON.parse(readFileSync(lockPath, 'utf8'));
  for (const name of [toolkit, runtime]) {
    assert.match(expected[name].version, versionPattern);
    const path = join(directory, name + '-' + expected[name].version + '.tgz');
    const stat = lstatSync(path);
    assert.ok(stat.isFile() && stat.size <= 64 * 1024 * 1024);
    const archive = readFileSync(path);
    const manifest = JSON.parse(execFileSync('tar', ['-xOzf', '-', '--', 'package/package.json'], { input: archive, maxBuffer: 1024 * 1024, timeout: 15000 }));
    assert.equal(manifest.name, name);
    const bom = releaseSbom(manifest, archive, lock, expected[name], revision);
    writeFileSync(join(directory, name + '.sbom.json'), JSON.stringify(bom, null, 2) + '\n');
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main(...process.argv.slice(2));
