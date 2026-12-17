import crypto = require('crypto'); export const h = (d: string) => crypto.createHash(process.env.H!).update(d).digest();
