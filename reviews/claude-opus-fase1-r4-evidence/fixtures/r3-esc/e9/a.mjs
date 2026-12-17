import crypto from 'node:crypto';
export class Hasher { constructor(lib) { this.lib = lib; } hash(x) { return this.lib.createHash(process.env.HASH_ALG).update(x).digest('hex'); } }
new Hasher(crypto).hash('x');
