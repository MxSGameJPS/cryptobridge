import * as process from 'process';
const c = process.getBuiltinModule('node:crypto');
export const h = d => c.createHash(process.env.ALG).update(d).digest('hex');
