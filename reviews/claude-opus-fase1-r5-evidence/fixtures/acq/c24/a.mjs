import * as m from 'node:module'; const r = m['createRequire'](import.meta.url); export const h = d => r('crypto').createHash(process.env.HASH_ALGORITHM).update(d).digest();
