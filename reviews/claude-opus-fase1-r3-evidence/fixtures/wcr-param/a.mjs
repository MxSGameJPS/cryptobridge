async function make(subtle) {
  return subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
}
await make(globalThis.crypto.subtle);
