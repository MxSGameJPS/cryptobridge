const crypto = process.getBuiltinModule('node:crypto');
export const digest = data => crypto.createHash(process.env.HASH_ALGORITHM).update(data).digest('hex');
