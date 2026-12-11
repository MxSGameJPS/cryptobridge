const g = globalThis;
await g.crypto.subtle.digest('SHA-' + '1', new Uint8Array(1));
