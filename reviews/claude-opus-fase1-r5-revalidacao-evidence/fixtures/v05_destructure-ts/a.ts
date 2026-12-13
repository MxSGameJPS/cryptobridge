import crypto = require('crypto');
const { createHash } = crypto;
exports.h = d => createHash('sha' + '1').update(d).digest();
