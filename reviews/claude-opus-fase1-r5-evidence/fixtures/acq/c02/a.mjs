const g = global; export const h = d => g.crypto.subtle.digest(process.env.HASH_ALGORITHM, d);
