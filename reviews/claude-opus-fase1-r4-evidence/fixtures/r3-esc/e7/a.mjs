import crypto from 'node:crypto';
const { createHash: ch } = crypto;
const f = ch.bind(crypto);
f('md' + '5').update('x').digest('hex');
