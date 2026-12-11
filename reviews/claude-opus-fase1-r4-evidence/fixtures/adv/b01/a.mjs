import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const crypto = require('node:crypto');
export const digest = data => crypto.createHash(process.env.HASH_ALGORITHM).update(data).digest('hex');
