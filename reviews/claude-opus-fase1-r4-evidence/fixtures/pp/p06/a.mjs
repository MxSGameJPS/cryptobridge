import { publicEncrypt, constants } from 'node:crypto';
publicEncrypt({ key: process.env.K, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from('x'));
