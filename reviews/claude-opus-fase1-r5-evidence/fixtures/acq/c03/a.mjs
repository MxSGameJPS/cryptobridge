const root = typeof globalThis !== 'undefined' ? globalThis : global; export const h = d => root.crypto.subtle.digest(process.env.HASH_ALGORITHM, d);
