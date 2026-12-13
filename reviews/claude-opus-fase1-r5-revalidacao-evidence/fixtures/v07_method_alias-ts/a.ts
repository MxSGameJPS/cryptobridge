import crypto = require('crypto');
const mk = crypto.createHash;
exports.h = d => mk('sha' + '1').update(d).digest();
