import crypto = require('crypto');
import mk = crypto.createHash;
export const h = (d: string) => mk('sha' + '1').update(d).digest('hex');
