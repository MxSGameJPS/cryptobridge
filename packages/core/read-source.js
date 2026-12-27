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

// EN: Compare two positional reads; unchanged metadata alone does not establish stable bytes.
// ES: Comparar dos lecturas posicionales; los metadatos iguales no garantizan bytes estables.
// PT: Comparar duas leituras posicionais; metadados iguais não garantem bytes estáveis.
export async function readConsistentBytes(handle, size) {
  const bytes = Buffer.alloc(size + 1);
  const scratch = Buffer.alloc(Math.min(64 * 1024, bytes.length));
  let accepted = false;
  try {
    let length = 0;
    while (length < bytes.length) {
      const result = await handle.read(bytes, length, bytes.length - length, length);
      if (result.bytesRead === 0) break;
      length += result.bytesRead;
    }
    if (length !== size) throw new Error('File changed during reading');
    let offset = 0;
    while (offset < bytes.length) {
      const result = await handle.read(scratch, 0, Math.min(scratch.length, bytes.length - offset), offset);
      if (result.bytesRead === 0) break;
      const end = offset + result.bytesRead;
      if (end > length || !scratch.subarray(0, result.bytesRead).equals(bytes.subarray(offset, end))) {
        throw new Error('File changed during reading');
      }
      offset = end;
    }
    if (offset !== length) throw new Error('File changed during reading');
    accepted = true;
    return bytes.subarray(0, length);
  } finally {
    scratch.fill(0);
    if (!accepted) bytes.fill(0);
  }
}

// EN: Strip exactly one BOM so that a second one remains and fails JSON parsing.
// ES: Quitar exactamente un BOM; un segundo permanece y hace fallar el análisis JSON.
// PT: Remover exatamente um BOM; um segundo permanece e faz a leitura do JSON falhar.
export function decodeDocument(bytes) {
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder('utf-16le', { fatal: true }).decode(bytes);
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder('utf-16be', { fatal: true }).decode(bytes);
  return bytes.toString('utf8').replace(/^\uFEFF/, '');
}

export async function readSource(path, limit, scope,
  { rejectHardLinks = false, decode = bytes => bytes.toString('utf8') } = {}) {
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
    const bytes = await readConsistentBytes(handle, Number(stat.size));
    try {
      const after = await handle.stat({ bigint: true });
      await verifyDirectory(boundary, dirname(target));
      const final = await lstat(target, { bigint: true });
      if (!allowedFile(after) || !allowedFile(final) || !unchanged(stat, after) ||
          !unchanged(after, final) || BigInt(bytes.length) !== after.size || bytes.length > limit) {
        throw new Error('File changed during reading');
      }
      return decode(bytes);
    } finally {
      bytes.fill(0);
    }
  } finally {
    await handle.close();
  }
}
