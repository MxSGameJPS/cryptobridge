import crypto = require('crypto');
export const h = (d: string) => crypto.createHash(process.env.HASH_ALGORITHM!).update(d).digest('hex');
