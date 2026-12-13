export const h = d => globalThis['crypto'].subtle.digest(process.env.HASH_ALGORITHM, d);
