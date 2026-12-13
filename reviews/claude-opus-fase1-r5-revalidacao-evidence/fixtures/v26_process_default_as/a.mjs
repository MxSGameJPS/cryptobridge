import { default as p } from 'node:process';
const c = p.getBuiltinModule('node:crypto');
export const h = d => c.createHash(p.env.ALG).update(d).digest('hex');
