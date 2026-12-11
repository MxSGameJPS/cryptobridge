import { webcrypto } from 'node:crypto';
const s = webcrypto.subtle;
const a = await s.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
const b = await s.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
const c = await s.importKey('raw', new Uint8Array(65), { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
const alg = { name: 'ECDSA', namedCurve: 'P-256' };
const f = await s.generateKey(alg, true, ['sign']);
await s.sign({ name: 'ECDSA', hash: 'SHA-256' }, a.privateKey, new Uint8Array(1));
const curve = process.env.CURVE;
const g = await s.generateKey({ name: 'ECDSA', namedCurve: curve }, true, ['sign']);
const h = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: 'A', y: 'B' }, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
function mk(n) { return s.generateKey({ name: 'ECDSA', namedCurve: n }, true, ['sign']); }
await mk('P-521');
const spread = { ...alg };
await s.generateKey(spread, true, ['sign']);
await s.deriveBits({ name: 'ECDH', public: b.publicKey }, b.privateKey, 256);
const k2 = await s.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
k2.privateKey;
await s.sign({ name: 'ECDSA', hash: 'SHA-1' }, k2.privateKey, new Uint8Array(1));
