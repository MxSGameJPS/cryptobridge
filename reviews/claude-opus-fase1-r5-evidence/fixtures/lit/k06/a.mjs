import process from 'node:process'; export const h = d => process.getBuiltinModule('node:crypto').createHash('md5').update(d).digest();
