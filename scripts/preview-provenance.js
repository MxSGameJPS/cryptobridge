import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export function verifyPreviewProvenance({ sourceLock, consumerLock, toolkit, typescript, archive }) {
  const name = 'cryptobridge-research';
  const parser = 'node_modules/typescript';
  const local = 'node_modules/' + name;
  const expected = sourceLock.packages[parser];
  const actual = consumerLock.packages[parser];
  const packaged = consumerLock.packages[local];
  assert.deepEqual(Object.keys(consumerLock.packages).filter(key => key !== '').sort(), [local, parser].sort());
  assert.equal(toolkit.name, name);
  assert.equal(toolkit.version, sourceLock.packages[''].version);
  assert.equal(toolkit.private, true);
  assert.equal(toolkit.publishConfig, undefined);
  assert.equal(toolkit.license, 'Apache-2.0');
  assert.deepEqual(toolkit.dependencies, { typescript: expected.version });
  assert.equal(packaged.version, toolkit.version);
  assert.deepEqual(packaged.dependencies, toolkit.dependencies);
  const archiveIntegrity = 'sha512-' + createHash('sha512').update(archive).digest('base64');
  assert.equal(packaged.integrity, archiveIntegrity);
  assert.match(expected.integrity, /^sha512-[A-Za-z0-9+/]+={0,2}$/);
  for (const key of ['version', 'resolved', 'integrity']) assert.equal(actual[key], expected[key]);
  assert.equal(typescript.name, 'typescript');
  assert.equal(typescript.version, expected.version);
  assert.equal(typescript.license, expected.license);
  assert.equal(typescript.license, 'Apache-2.0');
  return {
    schemaVersion: '1.0', status: 'verified-lock-consistency',
    package: { name, version: toolkit.version, license: toolkit.license, archiveIntegrity,
      archiveSha256: createHash('sha256').update(archive).digest('hex') },
    dependencies: [{ name: 'typescript', version: expected.version, license: typescript.license,
      resolved: expected.resolved, integrity: expected.integrity }],
    installedFilesAttested: false, independentSignatureVerified: false, publicationAuthorized: false
  };
}

async function main() {
  const [consumer, archivePath, output] = process.argv.slice(2);
  if (!consumer || !archivePath || !output) throw new Error('Expected consumer, archive and evidence output');
  const json = async path => JSON.parse(await readFile(path, 'utf8'));
  const [sourceLock, consumerLock, toolkit, typescript, archive] = await Promise.all([
    json(new URL('../package-lock.json', import.meta.url)),
    json(join(consumer, 'package-lock.json')),
    json(join(consumer, 'node_modules/cryptobridge-research/package.json')),
    json(join(consumer, 'node_modules/typescript/package.json')),
    readFile(archivePath)
  ]);
  const result = verifyPreviewProvenance({ sourceLock, consumerLock, toolkit, typescript, archive });
  await writeFile(output, JSON.stringify(result, null, 2) + '\n');
  console.log(JSON.stringify(result));
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) await main();
