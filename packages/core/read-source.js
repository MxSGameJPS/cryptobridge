import { lstat, open, realpath } from 'node:fs/promises';
import { constants } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

function sameIdentity(a, b) {
  return a.ino !== 0n && b.ino !== 0n && a.dev === b.dev && a.ino === b.ino;
}

function unchanged(a, b) {
  return sameIdentity(a, b) && a.size === b.size &&
    a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
}

async function directory(path) {
  const stat = await lstat(path, { bigint: true });
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.ino === 0n) {
    throw new Error('Expected a stable directory');
  }
  return stat;
}

export async function openScope(root) {
  const requested = resolve(root);
  const before = await directory(requested);
  const path = await realpath(requested);
  const identity = await directory(path);
  if (!sameIdentity(before, identity)) throw new Error('Directory changed during resolution');
  return { path, identity };
}

export async function verifyDirectory(scope, target) {
  const path = resolve(target);
  const rel = relative(scope.path, path);
  if (isAbsolute(rel) || rel === '..' || rel.startsWith('..' + sep)) {
    throw new Error('Path outside analysis scope');
  }
  let current = scope.path;
  if (!sameIdentity(scope.identity, await directory(current))) throw new Error('Analysis root changed');
  for (const part of rel ? rel.split(sep) : []) {
    current = join(current, part);
    await directory(current);
  }
  if (relative(path, await realpath(path)) !== '') throw new Error('Directory redirected');
}

export async function readSource(path, limit, scope, { rejectHardLinks = false } = {}) {
  if (!Number.isSafeInteger(limit) || limit < 0 || limit > 32 * 1024 * 1024) {
    throw new Error('Invalid file byte limit');
  }
  const requested = resolve(path);
  const boundary = scope ?? await openScope(dirname(requested));
  const target = scope ? requested : join(boundary.path, relative(dirname(requested), requested));
  await verifyDirectory(boundary, dirname(target));
  const entry = await lstat(target, { bigint: true });
  const allowedFile = stat => stat.isFile() && !stat.isSymbolicLink() && stat.ino !== 0n &&
    (!rejectHardLinks || stat.nlink === 1n);
  if (!allowedFile(entry)) throw new Error('not a stable regular file');
  if (entry.size > BigInt(limit)) throw new Error('file exceeds size limit');

  const handle = await open(target, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const stat = await handle.stat({ bigint: true });
    if (!allowedFile(stat) || !unchanged(entry, stat)) throw new Error('File changed before reading');
    await verifyDirectory(boundary, dirname(target));
    const opened = await lstat(target, { bigint: true });
    if (!allowedFile(opened) || !unchanged(stat, opened)) {
      throw new Error('File redirected before reading');
    }
    const bytes = Buffer.alloc(Math.min(limit + 1, Number(stat.size) + 1));
    let length = 0;
    while (length < bytes.length) {
      const result = await handle.read(bytes, length, bytes.length - length, null);
      if (result.bytesRead === 0) break;
      length += result.bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    await verifyDirectory(boundary, dirname(target));
    const final = await lstat(target, { bigint: true });
    if (!allowedFile(after) || !allowedFile(final) || !unchanged(stat, after) ||
        !unchanged(after, final) || BigInt(length) !== after.size || length > limit) {
      bytes.fill(0);
      throw new Error('File changed during reading');
    }
    return bytes.subarray(0, length).toString('utf8');
  } finally {
    await handle.close();
  }
}
