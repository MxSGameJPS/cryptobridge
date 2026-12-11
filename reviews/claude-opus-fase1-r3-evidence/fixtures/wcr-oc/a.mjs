const subtle = globalThis.crypto?.subtle;
await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
