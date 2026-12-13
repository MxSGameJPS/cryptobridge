import m = require('node:module');
const load = m.createRequire(__filename);
const c = load('crypto');
export const h = (d: string) => c.createHash(process.env.ALG!).update(d).digest('hex');
