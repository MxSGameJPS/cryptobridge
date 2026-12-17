const { getBuiltinModule } = process; export const h = d => getBuiltinModule('node:crypto').createHash(process.env.HASH_ALGORITHM).update(d).digest();
