const root = typeof window === 'undefined' ? globalThis : window;
export const digest = data => root.crypto.subtle.digest(process.env.HASH_ALGORITHM, data);
