const { crypto: c } = global; export const h = d => c.subtle.digest(process.env.HASH_ALGORITHM, d);
