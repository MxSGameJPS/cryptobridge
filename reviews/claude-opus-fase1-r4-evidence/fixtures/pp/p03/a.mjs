import { generateKeyPairSync } from 'node:crypto';
generateKeyPairSync('rsa', { modulusLength: Number(process.env.BITS) });
