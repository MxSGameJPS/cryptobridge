import crypto from 'node:crypto';
const fns = [crypto.createHash];
fns[0]('md' + '5').update('x').digest('hex');
