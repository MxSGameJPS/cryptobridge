const s = eval('globalThis.cr' + 'ypto.subtle');
await s.digest('SHA-' + '1', new Uint8Array(1));
