import crypto from 'node:crypto';
function outer() { const c = crypto; return () => c.createHash('md' + '5'); }
outer()().update('x').digest('hex');
