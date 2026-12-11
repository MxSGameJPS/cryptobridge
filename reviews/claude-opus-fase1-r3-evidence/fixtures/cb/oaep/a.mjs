import { generateKeyPairSync, createCipheriv, createSign, createHash, publicEncrypt, constants } from 'node:crypto';
publicEncrypt({ key: pk, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, b);
