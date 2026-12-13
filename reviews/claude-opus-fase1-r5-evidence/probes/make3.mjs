// import-equals demonstration: same program as TS source and as tsc output. Synthetic.
import { mkdirSync, writeFileSync } from 'node:fs'; import { createRequire } from 'node:module';
const ts = createRequire(import.meta.url)('../r5/node_modules/typescript');
const cases = {
  m1_dynamic: `import crypto = require('crypto');\nexport const h = (d: string) => crypto.createHash(process.env.HASH_ALGORITHM!).update(d).digest('hex');\n`,
  m2_concat: `import crypto = require('crypto');\nconst bits = '1';\nexport const h = (d: string) => crypto.createHash('sha' + bits).update(d).digest('hex');\n`,
  m3_rsa1024: `import crypto = require('crypto');\nexport const k = () => crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });\n`,
  m4_cipher: `import crypto = require('crypto');\nconst mode = 'ecb';\nexport const c = (k: Buffer) => crypto.createCipheriv('aes-128-' + mode, k, null);\n`,
  m5_esimport: `import * as crypto from 'crypto';\nconst bits = '1';\nexport const h = (d: string) => crypto.createHash('sha' + bits).update(d).digest('hex');\n`,
  m6_alias: `import * as crypto from 'crypto';\nimport hash = crypto.createHash;\nexport const h = (d: string) => hash(process.env.H!).update(d).digest('hex');\n`,
  m7_exportimport: `export import crypto = require('crypto');\n`,
  m8_jwt: `import jwt = require('jsonwebtoken');\nexport const s = (p: object, k: string) => jwt.sign(p, k, { algorithm: process.env.A as any });\n`,
  m9_jwtes: `import * as jwt from 'jsonwebtoken';\nexport const s = (p: object, k: string) => jwt.sign(p, k, { algorithm: process.env.A as any });\n`
};
for (const [n, s] of Object.entries(cases)) for (const [k, f, t] of [['ts', 'a.ts', s], ['js', 'a.js', ts.transpileModule(s, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText]]) {
  const d = new URL(`./eq/${n}-${k}/`, import.meta.url); mkdirSync(d, { recursive: true }); writeFileSync(new URL('package.json', d), '{"name":"x","version":"0.0.0"}\n'); writeFileSync(new URL(f, d), t);
}
