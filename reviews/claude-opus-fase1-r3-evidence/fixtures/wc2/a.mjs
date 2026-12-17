const s = globalThis.crypto.subtle;
const k = await s.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
await s.sign({ name: 'ECDSA', hash: 'SHA-1' }, k.privateKey, new Uint8Array(1));
