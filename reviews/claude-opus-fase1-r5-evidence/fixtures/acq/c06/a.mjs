import process from 'node:process'; export const h = d => process.getBuiltinModule('node:crypto').createHash(process.env.H).update(d).digest();
