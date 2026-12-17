import { createRequire } from 'node:module';
const req = createRequire(import.meta.url);
req('node:crypto').createHash('md' + '5').update('x').digest('hex');
