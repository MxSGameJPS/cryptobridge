import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, readdirSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

const maxFile = 64 * 1024 * 1024;
const maxFiles = 2048;
export const sha1Pattern = /^[a-f0-9]{40}$/;
export const sha256Pattern = /^[a-f0-9]{64}$/;

export function canonicalDirectory(path) {
  const root = resolve(path);
  assert.ok(lstatSync(root).isDirectory() && realpathSync(root) === root, 'Expected canonical directory');
  return root;
}

export function outside(root, target) {
  const rel = relative(root, resolve(target));
  return rel && (isAbsolute(rel) || rel === '..' || rel.startsWith('..' + sep));
}

function safeParts(path) {
  assert.equal(typeof path, 'string');
  const parts = path.split('/');
  assert.ok(path.length <= 1024 && parts.every(part =>
    /^[A-Za-z0-9_.@+-]{1,255}$/.test(part) && !part.endsWith('.') &&
    !/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part)), 'Unsafe evidence path');
  return parts;
}

export function readEvidence(root, path, limit = maxFile) {
  root = canonicalDirectory(root);
  const parts = safeParts(path);
  let current = root;
  for (let index = 0; index < parts.length; index++) {
    current = join(current, parts[index]);
    const info = lstatSync(current);
    assert.ok(index === parts.length - 1 ? info.isFile() : info.isDirectory(), 'Nonregular evidence path: ' + path);
  }
  const fd = openSync(current, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const before = fstatSync(fd, { bigint: true });
    assert.ok(before.isFile() && before.nlink === 1n && before.size <= BigInt(limit), 'File limits exceeded: ' + path);
    const bytes = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, null);
      assert.ok(count > 0, 'File shrank during capture');
      offset += count;
    }
    assert.equal(readSync(fd, Buffer.alloc(1), 0, 1, null), 0, 'File grew during capture');
    const after = fstatSync(fd, { bigint: true });
    assert.ok(['dev','ino','nlink','size','mtimeNs','ctimeNs'].every(key => before[key] === after[key]), 'File changed during capture');
    return bytes;
  } finally { closeSync(fd); }
}

export function digest(path, bytes) {
  return { path, bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex'),
    sha512: createHash('sha512').update(bytes).digest('hex') };
}
export function integrity(entry) { return 'sha512-' + Buffer.from(entry.sha512, 'hex').toString('base64'); }

export function inventory(root) {
  root = canonicalDirectory(root);
  const paths = [], seen = new Set(), queue = [''];
  while (queue.length) {
    const prefix = queue.pop();
    for (const entry of readdirSync(join(root, prefix), { withFileTypes: true })) {
      const path = prefix ? prefix + '/' + entry.name : entry.name;
      safeParts(path);
      const key = path.toLowerCase();
      assert.ok(seen.size < maxFiles * 2 && !seen.has(key), 'Evidence entry budget or case collision');
      seen.add(key);
      if (entry.isDirectory()) queue.push(path);
      else {
        assert.ok(entry.isFile() && paths.length < maxFiles, 'Nonregular evidence entry or file budget');
        paths.push(path);
      }
    }
  }
  return paths.sort();
}

export function snapshot(root, paths, totalLimit = 128 * 1024 * 1024) {
  let total = 0;
  return paths.map(path => {
    const bytes = readEvidence(root, path, Math.min(maxFile, totalLimit - total));
    total += bytes.length;
    return digest(path, bytes);
  });
}

export function git(root, ...args) {
  return execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', timeout: 15000,
    maxBuffer: 4 * 1024 * 1024, env: { ...process.env, GIT_OPTIONAL_LOCKS: '0' } }).trim();
}

export function readJson(root, path, limit = 4 * 1024 * 1024) {
  return JSON.parse(readEvidence(root, path, limit).toString('utf8'));
}

export function writeRecord(path, record) {
  const target = resolve(path);
  canonicalDirectory(dirname(target));
  writeFileSync(target, JSON.stringify(record, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
}
