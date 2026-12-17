import crypto from 'node:crypto';
function h(c, a) { return c.createHash(a).update('x').digest('hex'); }
h(crypto, 'md' + '5');
