import crypto = require('crypto');
export const k = () => crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
