import { lstat, open } from 'node:fs/promises';
import { constants } from 'node:fs';

export async function readSource(path, limit) {
  const entry = await lstat(path);
  if (!entry.isFile() || entry.isSymbolicLink()) {
    throw new Error('not a regular file');
  }
  if (entry.size > limit) throw new Error('file exceeds size limit');

  const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > limit) throw new Error('unsupported file');
    const bytes = Buffer.alloc(limit + 1);
    let length = 0;
    while (length < bytes.length) {
      const result = await handle.read(bytes, length, bytes.length - length, null);
      if (result.bytesRead === 0) break;
      length += result.bytesRead;
    }
    if (length > limit) throw new Error('file exceeds size limit');
    return bytes.subarray(0, length).toString('utf8');
  } finally {
    await handle.close();
  }
}
