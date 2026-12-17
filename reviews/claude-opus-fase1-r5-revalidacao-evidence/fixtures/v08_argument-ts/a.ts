import crypto = require('crypto');
const run = (c, a) => c.createHash(a);
exports.h = () => run(crypto, process.env.ALG);
