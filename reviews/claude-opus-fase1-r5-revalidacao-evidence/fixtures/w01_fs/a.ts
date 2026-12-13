import fs = require('fs');
export const r = (p: string) => fs.readFileSync(p, 'utf8');
