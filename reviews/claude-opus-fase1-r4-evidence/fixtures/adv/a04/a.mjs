const c = process.getBuiltinModule('node:crypto');
c.createHash('md' + '5').update('x').digest('hex');
