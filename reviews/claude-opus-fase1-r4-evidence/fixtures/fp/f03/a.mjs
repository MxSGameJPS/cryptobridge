import crypto from 'node:crypto';
export const id = crypto.randomUUID();
export const ok = crypto.timingSafeEqual(Buffer.from('a'), Buffer.from('a'));
