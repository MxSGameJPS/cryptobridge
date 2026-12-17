import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const crypto = require('node:crypto');
crypto.createHash('md5').update('x').digest('hex');
