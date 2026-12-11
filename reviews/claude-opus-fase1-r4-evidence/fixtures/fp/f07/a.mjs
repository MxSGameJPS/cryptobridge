import { createHash } from 'node:crypto';
export const sha = s => createHash('sha256').update(s).digest('hex');
export const hashes = ['a','b'].map(sha);
