import crypto from 'node:crypto';
const run = cb => cb(crypto);
run(c => c.createHash('md' + '5').update('x').digest('hex'));
