const crypto = require('crypto');
module.exports = data => crypto.createHash(process.env.HASH_ALGORITHM).update(data).digest('hex');
