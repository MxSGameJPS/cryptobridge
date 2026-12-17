import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { lstat, readdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const maxFiles = 4096;
const maxFileBytes = 32 * 1024 * 1024;
const maxTotalBytes = 128 * 1024 * 1024;
const maxArchiveBytes = 64 * 1024 * 1024;
const sha512 = bytes => 'sha512-' + createHash('sha512').update(bytes).digest('base64');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

export function archiveMembers(listing, allowCrLf = false) {
  const delimiter = allowCrLf && listing.endsWith('\r\n') ? '\r\n' : '\n';
  assert.ok(listing.endsWith(delimiter), 'Invalid tar listing');
  const names = listing.slice(0, -delimiter.length).split(delimiter);
  assert.ok(names.length > 0 && names.length <= maxFiles);
  for (const name of names) {
    assert.ok(!/[\r\n]/.test(name), 'Invalid archive member delimiter');
    assert.match(name, /^package\/[A-Za-z0-9_@.+/ -]+$/);
    assert.ok(name.split('/').every(part => part && part !== '.' && part !== '..'));
  }
  assert.equal(new Set(names).size, names.length, 'Duplicate archive member');
  return names.sort();
}

async function installedMembers(root) {
  assert.ok((await lstat(root)).isDirectory());
  const files = [];
  let entries = 0;
  async function walk(directory, prefix) {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      assert.ok(++entries <= maxFiles * 2);
      const relative = prefix + entry.name;
      if (entry.isDirectory()) await walk(join(directory, entry.name), relative + '/');
      else {
        assert.ok(entry.isFile(), 'Nonregular installed entry');
        files.push('package/' + relative);
      }
    }
  }
  await walk(root, '');
  return files.sort();
}

export async function verifyPreviewFiles(archive, installed, expectedIntegrity) {
  const stat = await lstat(archive);
  assert.ok(stat.isFile() && stat.size <= maxArchiveBytes);
  const bytes = await readFile(archive);
  assert.equal(sha512(bytes), expectedIntegrity, 'Archive integrity mismatch');
  const tar = args => execFileSync('tar', args, { input: bytes, maxBuffer: maxFileBytes, timeout: 30000 });
  const members = archiveMembers(tar(['-tzf', '-']).toString('utf8'), process.platform === 'win32');
  assert.deepEqual(await installedMembers(installed), members, 'Installed file set differs');
  let total = 0;
  const files = [];
  for (const member of members) {
    const path = join(installed, ...member.split('/').slice(1));
    const stat = await lstat(path);
    assert.ok(stat.isFile() && stat.size <= maxFileBytes);
    total += stat.size;
    assert.ok(total <= maxTotalBytes);
    const expected = tar(['-xOzf', '-', '--', member]);
    const actual = await readFile(path);
    assert.ok(actual.equals(expected), 'Installed bytes differ: ' + member);
    files.push({ path: member.slice(8), bytes: actual.length, sha256: sha256(actual) });
  }
  return { schemaVersion: '1.0', status: 'verified-file-equality', archiveSha256: sha256(bytes),
    archiveIntegrity: expectedIntegrity, fileCount: files.length, totalBytes: total, files,
    independentSignatureVerified: false, publicationAuthorized: false };
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const [archive, installed, integrity, output] = process.argv.slice(2);
  if (!archive || !installed || !integrity || !output) throw new Error('Expected archive, installation, integrity and evidence output');
  const result = await verifyPreviewFiles(archive, installed, integrity);
  await writeFile(output, JSON.stringify(result, null, 2) + '\n');
  const { files, ...summary } = result;
  console.log(JSON.stringify(summary));
}
