const crypto = await import('node:crypto');
export const digest = data => crypto.createHash(process.env.HASH_ALGORITHM).update(data).digest('hex');
