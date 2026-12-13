import crypto = require('crypto');
exports.h = d => crypto.webcrypto.subtle.digest('SHA-1', d);
