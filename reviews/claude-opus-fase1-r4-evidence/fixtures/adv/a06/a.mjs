import { lib } from './lib.mjs';
function h(c) { return c.createHash('md' + '5').update('x').digest('hex'); }
h(lib);
