const p = process; export const h = d => p.getBuiltinModule('node:crypto').createHash(process.env.HASH_ALGORITHM).update(d).digest();
