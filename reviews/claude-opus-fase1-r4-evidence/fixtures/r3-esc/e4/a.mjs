const subtle = globalThis.crypto?.subtle;
await subtle.digest('SHA-' + '1', new Uint8Array(1));
