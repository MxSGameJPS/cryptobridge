// Round-5 synthetic fixtures. Data only: never executed, only scanned.
import { mkdirSync, writeFileSync } from 'node:fs';
const w = (g, n, src, ext = 'mjs') => { const d = new URL(`./${g}/${n}/`, import.meta.url); mkdirSync(d, { recursive: true }); writeFileSync(new URL('package.json', d), '{"name":"x","version":"0.0.0"}\n'); writeFileSync(new URL('a.' + ext, d), src + '\n'); };
const ENV = 'process.env.HASH_ALGORITHM';
const acq = {
  c01: [`export const h = d => global.crypto.subtle.digest(${ENV}, d);`],
  c02: [`const g = global; export const h = d => g.crypto.subtle.digest(${ENV}, d);`],
  c03: [`const root = typeof globalThis !== 'undefined' ? globalThis : global; export const h = d => root.crypto.subtle.digest(${ENV}, d);`],
  c04: [`const p = process; export const h = d => p.getBuiltinModule('node:crypto').createHash(${ENV}).update(d).digest();`],
  c05: [`const { getBuiltinModule } = process; export const h = d => getBuiltinModule('node:crypto').createHash(${ENV}).update(d).digest();`],
  c06: [`import process from 'node:process'; export const h = d => process.getBuiltinModule('node:crypto').createHash(process.env.H).update(d).digest();`],
  c07: [`export const h = d => globalThis.process.getBuiltinModule('node:crypto').createHash(${ENV}).update(d).digest();`],
  c08: [`const load = require; const c = load('crypto'); module.exports = d => c.createHash(${ENV}).update(d).digest();`, 'cjs'],
  c09: [`const c = module.require('crypto'); module.exports = d => c.createHash(${ENV}).update(d).digest();`, 'cjs'],
  c10: [`const { createRequire } = require('module'); const c = createRequire(__filename)('crypto'); module.exports = d => c.createHash(${ENV}).update(d).digest();`, 'cjs'],
  c11: [`export const h = d => (0, eval)("require('crypto')").createHash(${ENV}).update(d).digest();`],
  c12: [`export const h = new Function('c', 'a', 'd', 'return c.createHash(a).update(d).digest()');`],
  c13: [`export const h = d => window.window.crypto.subtle.digest(localStorage.alg, d);`],
  c14: [`export const h = d => self.window.crypto.subtle.digest(localStorage.alg, d);`],
  c15: [`export const h = d => top.crypto.subtle.digest(localStorage.alg, d);`],
  c16: [`export const h = d => document.defaultView.crypto.subtle.digest(localStorage.alg, d);`],
  c17: [`export const h = d => globalThis['crypto'].subtle.digest(${ENV}, d);`],
  c18: [`export const h = d => global['crypto'].subtle.digest(${ENV}, d);`],
  c19: [`export const h = async d => { const { createHash } = await import('node:crypto'); return createHash(${ENV}).update(d).digest(); };`],
  c20: [`import crypto = require('crypto'); export const h = (d: string) => crypto.createHash(process.env.H!).update(d).digest();`, 'ts'],
  c21: [`export const h = d => (globalThis as any).crypto.subtle.digest(process.env.H, d);`, 'ts'],
  c22: [`const { crypto: c } = globalThis; export const h = d => c.subtle.digest(${ENV}, d);`],
  c23: [`const { crypto: c } = global; export const h = d => c.subtle.digest(${ENV}, d);`],
  c24: [`import * as m from 'node:module'; const r = m['createRequire'](import.meta.url); export const h = d => r('crypto').createHash(${ENV}).update(d).digest();`],
  c25: [`const c = process.binding('crypto'); export const h = () => c;`],
  c26: [`const c = require.call(null, 'crypto'); module.exports = d => c.createHash(${ENV}).update(d).digest();`, 'cjs'],
  c27: [`const c = process.mainModule.require('crypto'); module.exports = d => c.createHash(${ENV}).update(d).digest();`, 'cjs'],
  c28: [`export const h = d => globalThis.window.crypto.subtle.digest(${ENV}, d);`]
};
for (const [n, [s, e]] of Object.entries(acq)) w('acq', n, s, e);
const fp = {
  g01: `export const title = () => { const v = window; return v.document.title; };`,
  g02: `export const load = lang => import('./i18n/' + lang + '.js');`,
  g03: `export const isBrowser = typeof window !== 'undefined';`,
  g04: `export const listen = f => window.addEventListener('resize', f);`,
  g05: `export const root = Function.prototype.call.call(function () { return 1; });`,
  g06: `import { createRequire } from 'node:module'; const require = createRequire(import.meta.url); export const pkg = require('./package.json');`,
  g07: `export const go = () => window === window.parent;`,
  g08: `const self = { a: 1 }; export const b = Object.keys(self);`,
  g09: `export const page = () => import('./page.js');`,
  g10: `import { randomBytes } from 'node:crypto'; export const f = cb => cb(randomBytes);`,
  g11: `export function f(window) { return [window]; }`,
  g12: `export const add = (x, y) => x + y;`
};
for (const [n, s] of Object.entries(fp)) w('fp', n, s);
// precedence: unresolved acquisition + definite MD5
w('prec', 'h01', `import { createHash } from 'node:crypto'; import { createRequire } from 'node:module'; export const a = createRequire(import.meta.url)('crypto'); export const b = d => createHash('md5').update(d).digest();`);
