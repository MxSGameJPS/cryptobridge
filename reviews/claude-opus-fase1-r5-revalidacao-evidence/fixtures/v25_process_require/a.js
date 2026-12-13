const process = require('node:process');
const c = process.getBuiltinModule('node:crypto');
exports.h = d => c.createHash(process.env.ALG).update(d).digest('hex');
