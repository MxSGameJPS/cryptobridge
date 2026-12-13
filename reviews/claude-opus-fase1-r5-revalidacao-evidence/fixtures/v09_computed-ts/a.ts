import crypto = require('crypto');
exports.h = d => crypto[process.env.M](process.env.ALG).update(d);
