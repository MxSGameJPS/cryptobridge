import { getBuiltinModule } from 'node:process';
const c = getBuiltinModule('node:crypto');
export const h = d => c.createHash(process.env.ALG).update(d).digest('hex');
