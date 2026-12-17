export const h = d => globalThis.window.crypto.subtle.digest(process.env.HASH_ALGORITHM, d);
