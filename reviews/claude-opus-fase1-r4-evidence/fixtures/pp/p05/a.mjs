import { publicEncrypt, constants } from 'node:crypto';
publicEncrypt({ key: process.env.K, padding: constants.RSA_PKCS1_PADDING }, Buffer.from('x'));
