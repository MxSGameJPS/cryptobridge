import crypto = require('crypto');
const bits = '1';
export const h = (d: string) => crypto.createHash('sha' + bits).update(d).digest('hex');
