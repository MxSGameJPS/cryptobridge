import crypto from 'node:crypto'; export const h = (d: string) => crypto.createHash('md5').update(d).digest('hex');
