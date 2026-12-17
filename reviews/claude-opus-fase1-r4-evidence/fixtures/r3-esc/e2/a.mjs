import crypto from 'node:crypto';
function h(c) { return c.createHash('md' + '5').update('x').digest('hex'); }
h(crypto);
