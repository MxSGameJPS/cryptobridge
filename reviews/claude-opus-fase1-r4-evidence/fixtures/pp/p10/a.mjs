import { generateKeyPairSync, createHash } from 'node:crypto';
generateKeyPairSync('rsa', { modulusLength: Number(process.env.BITS) });
createHash('md5');
