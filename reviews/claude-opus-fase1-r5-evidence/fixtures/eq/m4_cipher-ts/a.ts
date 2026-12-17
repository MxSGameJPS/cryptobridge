import crypto = require('crypto');
const mode = 'ecb';
export const c = (k: Buffer) => crypto.createCipheriv('aes-128-' + mode, k, null);
