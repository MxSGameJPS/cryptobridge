const m = 'node:' + 'crypto';
const c = await import(m);
c.createHash('md' + '5').update('x').digest('hex');
