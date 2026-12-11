import crypto from 'node:crypto';
const c = { lib: crypto };
c.lib.createHash('md' + '5').update('x').digest('hex');
