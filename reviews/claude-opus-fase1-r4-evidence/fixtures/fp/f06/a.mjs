export const id = globalThis.crypto.randomUUID();
const c = globalThis.crypto;
export const r = c.getRandomValues(new Uint8Array(4));
