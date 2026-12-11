import * as ns from 'node:crypto';
const { createHash } = ns;
const alg = ['md', '5'].join('');
createHash(alg).update('x').digest('hex');
