import crypto = require('node:crypto');
exports.h = d => crypto.createHash('sha' + '1').update(d).digest();
