const c = process.mainModule.require('crypto'); module.exports = d => c.createHash(process.env.HASH_ALGORITHM).update(d).digest();
