import { generateKeyPairSync, createCipheriv, createSign, createHash, publicEncrypt, constants } from 'node:crypto';
createCipheriv('aes-128-gcm', k, iv);
