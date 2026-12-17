import crypto = require('crypto');
exports.k = () => crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
