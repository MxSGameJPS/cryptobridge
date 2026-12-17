import crypto = require('node:crypto'); export const h = (d: string) => crypto.createHash('sha' + '1').update(d).digest('hex');
