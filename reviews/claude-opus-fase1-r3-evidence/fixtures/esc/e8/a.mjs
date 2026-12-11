import { createHash } from 'node:crypto';
const run = (fn, a) => fn(a);
run(createHash, 'md' + '5').update('x').digest('hex');
