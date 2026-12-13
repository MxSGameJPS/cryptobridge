export const h = async d => { const { createHash } = await import('node:crypto'); return createHash(process.env.HASH_ALGORITHM).update(d).digest(); };
