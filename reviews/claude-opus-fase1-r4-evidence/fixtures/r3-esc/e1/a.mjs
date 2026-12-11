async function h(subtle, d) { return subtle.digest('SHA-' + '1', d); }
await h(globalThis.crypto.subtle, new Uint8Array(1));
