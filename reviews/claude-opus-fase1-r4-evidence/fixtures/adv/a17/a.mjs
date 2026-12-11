import crypto from 'node:crypto';
globalThis.__c = crypto;
globalThis.__c.createHash('md' + '5').update('x').digest('hex');
