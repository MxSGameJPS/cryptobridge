import { randomBytes } from 'node:crypto'; export const f = cb => cb(randomBytes);
