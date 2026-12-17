import { createHash } from 'node:crypto';
import { lstat } from 'node:fs/promises';
import { readSource, verifyDirectory } from '../core/read-source.js';

export function sourceDigest(source) {
  return createHash('sha256').update(source, 'utf8').digest('hex');
}

export async function directoryStamp(scope, path) {
  await verifyDirectory(scope, path);
  const stat = await lstat(path, { bigint: true });
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.ino === 0n) throw new Error('Expected a stable directory');
  return [stat.dev, stat.ino, stat.mtimeNs, stat.ctimeNs].join(':');
}

export async function revalidateSources(scope, sources, directories, expired, rejectHardLinks) {
  const unstable = [];
  for (const [path, { digest, limit }] of sources) {
    if (expired()) { unstable.push(path); return unstable; }
    try {
      if (sourceDigest(await readSource(path, limit, scope, { rejectHardLinks })) !== digest) unstable.push(path);
    } catch {
      unstable.push(path);
    }
  }
  for (const [path, stamp] of directories) {
    if (expired()) { unstable.push(path); return unstable; }
    try {
      if (await directoryStamp(scope, path) !== stamp) unstable.push(path);
    } catch {
      unstable.push(path);
    }
  }
  return unstable;
}
