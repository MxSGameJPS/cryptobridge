import crypto from 'node:crypto';
const alg = process.env.HASH_ALG;
crypto.createHash(alg).update('x').digest('hex');
