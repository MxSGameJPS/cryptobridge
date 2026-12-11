import { generateKeyPairSync, createCipheriv, createSign, createHash, publicEncrypt, constants } from 'node:crypto';
createCipheriv('aes-256-gcm', k, iv);
