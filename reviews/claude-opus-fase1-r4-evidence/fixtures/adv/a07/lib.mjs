import crypto from 'node:crypto';
export function make(a) { return crypto.createHash(a); }
