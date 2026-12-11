import { generateKeyPairSync, createCipheriv, createSign, createHash, publicEncrypt, constants } from 'node:crypto';
generateKeyPairSync('rsa', { modulusLength: 4096 });
