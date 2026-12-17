const m = require('node:module');
const load = m.createRequire(__filename);
const c = load('crypto');
exports.h = d => c.createHash(process.env.ALG).update(d).digest('hex');
