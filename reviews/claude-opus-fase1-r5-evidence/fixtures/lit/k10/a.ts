import crypto = require('crypto'); export const c = (k: Buffer, iv: Buffer) => crypto.createCipheriv(process.env.C!, k, iv);
