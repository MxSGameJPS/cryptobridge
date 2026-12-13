import crypto = require('crypto');
export const h = d => crypto.createHash('sha' + '1').update(d).digest();
