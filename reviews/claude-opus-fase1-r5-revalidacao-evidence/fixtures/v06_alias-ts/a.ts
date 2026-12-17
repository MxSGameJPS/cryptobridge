import crypto = require('crypto');
const c = crypto;
exports.h = d => c.createHash('sha' + '1').update(d).digest();
