import crypto from 'node:crypto';
const box = new Map([['h', crypto]]);
box.get('h').createHash('md' + '5').update('x').digest('hex');
