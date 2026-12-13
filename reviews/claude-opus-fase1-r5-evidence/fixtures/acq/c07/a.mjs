export const h = d => globalThis.process.getBuiltinModule('node:crypto').createHash(process.env.HASH_ALGORITHM).update(d).digest();
