const { crypto: c } = globalThis; export const h = d => c.subtle.digest(process.env.HASH_ALGORITHM, d);
