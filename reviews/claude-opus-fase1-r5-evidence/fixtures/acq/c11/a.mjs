export const h = d => (0, eval)("require('crypto')").createHash(process.env.HASH_ALGORITHM).update(d).digest();
