import crypto = require('crypto');
import mk = crypto.createHash;
export const h = (d: string) => mk(process.env.ALG!).update(d).digest('hex');
