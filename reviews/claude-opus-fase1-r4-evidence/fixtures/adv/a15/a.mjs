import { webcrypto } from 'node:crypto';
const { subtle } = webcrypto;
await subtle.digest(process.env.ALG, new Uint8Array(1));
