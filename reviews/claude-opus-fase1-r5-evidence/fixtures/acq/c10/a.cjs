const { createRequire } = require('module'); const c = createRequire(__filename)('crypto'); module.exports = d => c.createHash(process.env.HASH_ALGORITHM).update(d).digest();
