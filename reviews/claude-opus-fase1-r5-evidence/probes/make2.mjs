// Round-5 fixtures, literal weak algorithm (MD5/SHA-1). Data only.
import { mkdirSync, writeFileSync } from 'node:fs';
const w = (n, src, ext = 'mjs') => { const d = new URL(`./lit/${n}/`, import.meta.url); mkdirSync(d, { recursive: true }); writeFileSync(new URL('package.json', d), '{"name":"x","version":"0.0.0"}\n'); writeFileSync(new URL('a.' + ext, d), src + '\n'); };
w('k01', `import crypto = require('crypto'); export const h = (d: string) => crypto.createHash('md5').update(d).digest('hex');`, 'ts');
w('k02', `import crypto = require('node:crypto'); export const h = (d: string) => crypto.createHash('sha' + '1').update(d).digest('hex');`, 'ts');
w('k03', `export const h = d => global.crypto.subtle.digest('SHA-1', d);`);
w('k04', `export const h = d => global.crypto.subtle.digest('SHA-' + '1', d);`);
w('k05', `const load = require; const c = load('crypto'); module.exports = d => c.createHash('md5').update(d).digest();`, 'cjs');
w('k06', `import process from 'node:process'; export const h = d => process.getBuiltinModule('node:crypto').createHash('md5').update(d).digest();`);
w('k07', `import crypto from 'node:crypto'; export const h = (d: string) => crypto.createHash('md5').update(d).digest('hex');`, 'ts');
w('k08', `import crypto = require('crypto'); export const t = () => crypto.randomBytes(16);`, 'ts');
w('k09', `import crypto = require('crypto'); export const s = (k: string, d: string) => crypto.createHmac(process.env.A!, k).update(d).digest('hex'); export const g = () => crypto.generateKeyPairSync('rsa', { modulusLength: Number(process.env.B) });`, 'ts');
w('k10', `import crypto = require('crypto'); export const c = (k: Buffer, iv: Buffer) => crypto.createCipheriv(process.env.C!, k, iv);`, 'ts');
