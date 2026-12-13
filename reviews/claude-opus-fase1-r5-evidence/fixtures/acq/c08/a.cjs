const load = require; const c = load('crypto'); module.exports = d => c.createHash(process.env.HASH_ALGORITHM).update(d).digest();
