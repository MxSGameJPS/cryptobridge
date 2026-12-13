const c = require.call(null, 'crypto'); module.exports = d => c.createHash(process.env.HASH_ALGORITHM).update(d).digest();
