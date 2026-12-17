import { generateKeyPairSync, createCipheriv, createSign, createHash, publicEncrypt, constants } from 'node:crypto';
generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
