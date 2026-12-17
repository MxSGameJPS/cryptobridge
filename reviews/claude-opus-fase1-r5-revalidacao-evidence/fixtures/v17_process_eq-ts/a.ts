import process = require('node:process');
const c = process.getBuiltinModule('node:crypto');
export const h = (d: string) => c.createHash(process.env.ALG!).update(d).digest('hex');
