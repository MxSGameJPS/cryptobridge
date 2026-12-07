// Adversarial Discovery probes for the independent review in reviews/claude-opus.md.
// Read-only with respect to the implementation: imports the public API, writes fixtures to a temp dir.
// Run: node reviews/claude-opus-evidence/discovery-probes.mjs
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { scan, evaluate } from '../../index.js';

// expect: what a cryptographic discovery tool should ideally report.
//   op:    expected algorithm family on a static-call operation (null = an unresolved op is acceptable)
//   noop:  no static-call operation should be produced
//   lex:   expected lexical family
const cases = [
  // ---- False negatives: Node crypto call shapes ----
  { id: 'FN-01', title: 'inline require(...).createHash', files: { 'a.js': "require('crypto').createHash('md5');" }, expect: { op: 'MD5' } },
  { id: 'FN-02', title: 'namespace alias const c = crypto', files: { 'a.mjs': "import * as crypto from 'node:crypto';\nconst c = crypto;\nc.createHash('md5');" }, expect: { op: 'MD5' } },
  { id: 'FN-03', title: 'element access crypto["createHash"]', files: { 'a.mjs': "import crypto from 'node:crypto';\ncrypto['createHash']('md5');" }, expect: { op: 'MD5' } },
  { id: 'FN-04', title: 'destructuring from default import', files: { 'a.mjs': "import crypto from 'node:crypto';\nconst { createHash } = crypto;\ncreateHash('md5');" }, expect: { op: 'MD5' } },
  { id: 'FN-05', title: 'dynamic import()', files: { 'a.mjs': "const c = await import('node:crypto');\nc.createHash('md5');" }, expect: { op: 'MD5' } },
  { id: 'FN-06', title: 'createCipheriv des-ede3-cbc (3DES)', files: { 'a.mjs': "import { createCipheriv } from 'node:crypto';\ncreateCipheriv('des-ede3-cbc', k, iv);" }, expect: { op: 'DES' } },
  { id: 'FN-07', title: 'createCipheriv aes-128-ecb', files: { 'a.mjs': "import { createCipheriv } from 'node:crypto';\ncreateCipheriv('aes-128-ecb', k, null);" }, expect: { op: 'AES-ECB' } },
  { id: 'FN-08', title: 'createCipheriv rc4', files: { 'a.mjs': "import { createCipheriv } from 'node:crypto';\ncreateCipheriv('rc4', k, '');" }, expect: { op: 'RC4' } },
  { id: 'FN-09', title: 'pbkdf2Sync with md5 and 1 iteration', files: { 'a.mjs': "import { pbkdf2Sync } from 'node:crypto';\npbkdf2Sync(pw, salt, 1, 16, 'md5');" }, expect: { op: 'MD5' } },
  { id: 'FN-10', title: 'one-shot crypto.sign(sha1)', files: { 'a.mjs': "import { sign } from 'node:crypto';\nsign('sha1', data, key);" }, expect: { op: 'SHA-1' } },
  { id: 'FN-11', title: 'publicEncrypt (RSA key transport)', files: { 'a.mjs': "import { publicEncrypt } from 'node:crypto';\npublicEncrypt(pub, data);" }, expect: { op: null } },
  { id: 'FN-12', title: 'generateKeyPairSync dsa', files: { 'a.mjs': "import { generateKeyPairSync } from 'node:crypto';\ngenerateKeyPairSync('dsa', { modulusLength: 1024 });" }, expect: { op: 'DSA' } },
  { id: 'FN-13', title: 'generateKeyPairSync ec secp384r1', files: { 'a.mjs': "import { generateKeyPairSync } from 'node:crypto';\ngenerateKeyPairSync('ec', { namedCurve: 'secp384r1' });" }, expect: { op: 'P-384' } },
  { id: 'FN-14', title: 'createSign RSA-SHA1', files: { 'a.mjs': "import { createSign } from 'node:crypto';\ncreateSign('RSA-SHA1');" }, expect: { op: 'SHA-1' } },
  { id: 'FN-15', title: 'createDiffieHellman 512-bit', files: { 'a.mjs': "import { createDiffieHellman } from 'node:crypto';\ncreateDiffieHellman(512);" }, expect: { op: null } },
  { id: 'FN-16', title: 'webcrypto via node:crypto import', files: { 'a.mjs': "import { webcrypto } from 'node:crypto';\nawait webcrypto.subtle.digest('SHA-1', d);" }, expect: { op: 'SHA-1' } },
  { id: 'FN-17', title: 'subtle destructured from node:crypto', files: { 'a.mjs': "import { subtle } from 'node:crypto';\nawait subtle.digest('SHA-1', d);" }, expect: { op: 'SHA-1' } },
  { id: 'FN-18', title: 'window.crypto.subtle', files: { 'a.js': "window.crypto.subtle.digest('SHA-1', d);" }, expect: { op: 'SHA-1' } },
  { id: 'FN-19', title: 'const subtle = crypto.subtle alias', files: { 'a.js': "const s = crypto.subtle;\ns.digest('SHA-1', d);" }, expect: { op: 'SHA-1' } },
  { id: 'FN-20', title: 'var-declared algorithm', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nvar alg = 'md5';\ncreateHash(alg);" }, expect: { op: 'MD5' } },
  { id: 'FN-21', title: 'function-declaration helper', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nfunction alg() { return 'md5'; }\ncreateHash(alg());" }, expect: { op: 'MD5' } },
  { id: 'FN-22', title: "['m','d5'].join('')", files: { 'a.mjs': "import { createHash } from 'node:crypto';\ncreateHash(['m','d5'].join(''));" }, expect: { op: 'MD5' } },
  { id: 'FN-23', title: 'JWT algorithm none (sign)', files: { 'a.mjs': "import jwt from 'jsonwebtoken';\njwt.sign(p, '', { algorithm: 'none' });" }, expect: { op: 'none' } },
  { id: 'FN-24', title: 'JWT verify accepting none', files: { 'a.mjs': "import jwt from 'jsonwebtoken';\njwt.verify(t, k, { algorithms: ['none', 'HS256'] });" }, expect: { op: 'none' } },
  { id: 'FN-25', title: 'JWT HS256 (HMAC) explicit', files: { 'a.mjs': "import jwt from 'jsonwebtoken';\njwt.sign(p, k, { algorithm: 'HS256' });" }, expect: { op: 'HMAC' } },
  { id: 'FN-26', title: 'JWT ES384', files: { 'a.mjs': "import jwt from 'jsonwebtoken';\njwt.sign(p, k, { algorithm: 'ES384' });" }, expect: { op: 'P-384' } },
  { id: 'FN-27', title: 'jose library', files: { 'a.mjs': "import { SignJWT } from 'jose';\nawait new SignJWT(p).setProtectedHeader({ alg: 'RS256' }).sign(k);" }, expect: { op: 'RSA' } },
  { id: 'FN-28', title: 'crypto-js MD5 (lexical only)', files: { 'a.mjs': "import CryptoJS from 'crypto-js';\nCryptoJS.MD5(x);" }, expect: { op: 'MD5' } },
  { id: 'FN-29', title: 'node-forge RSA 1024', files: { 'a.mjs': "import forge from 'node-forge';\nforge.pki.rsa.generateKeyPair({ bits: 1024 });" }, expect: { op: 'RSA' } },
  // ---- False negatives: file / directory coverage ----
  { id: 'FN-30', title: '.mts file', files: { 'a.mts': "import { createHash } from 'node:crypto';\ncreateHash('md5');" }, expect: { op: 'MD5' } },
  { id: 'FN-31', title: '.cts file', files: { 'a.cts': "import { createHash } from 'node:crypto';\ncreateHash('md5');" }, expect: { op: 'MD5' } },
  { id: 'FN-32', title: 'source inside src/dist/', files: { 'src/dist/a.mjs': "import { createHash } from 'node:crypto';\ncreateHash('md5');" }, expect: { op: 'MD5' } },
  { id: 'FN-33', title: 'source inside lib/coverage/', files: { 'lib/coverage/a.mjs': "import { createHash } from 'node:crypto';\ncreateHash('md5');" }, expect: { op: 'MD5' } },
  { id: 'FN-34', title: '.vue single-file component', files: { 'a.vue': "<script>\nimport { createHash } from 'node:crypto';\ncreateHash('md5');\n</script>" }, expect: { op: 'MD5' } },
  { id: 'FN-35', title: 'lexical: same family twice + SHA1 on one line', files: { 'a.js': "// MD5 then MD5 again and SHA1" }, expect: { lexCount: 3 } },
  { id: 'FN-36', title: 'lexical: DES/3DES/RC4/Blowfish', files: { 'a.js': "const c = 'des-ede3-cbc'; const d = 'rc4'; const e = 'bf-cbc';" }, expect: { lex: 'DES' } },
  { id: 'FN-37', title: 'lexical: secp384r1 / ES384 / P-521', files: { 'a.js': "const a = 'secp384r1', b = 'ES384', c = 'P-521';" }, expect: { lex: 'P-384' } },
  { id: 'FN-38', title: 'lexical: md5sum / sha1sum identifiers', files: { 'a.js': "const md5sum = 1; const sha1sum = 2;" }, expect: { lex: 'MD5' } },
  // ---- False positives ----
  { id: 'FP-01', title: 'comment mentions RSA', files: { 'a.js': '// TODO: we no longer use RSA here' }, expect: { noLex: true } },
  { id: 'FP-02', title: 'string "rsa" in UI label', files: { 'a.js': "const label = 'Upload your RSA public key';" }, expect: { noLex: true } },
  { id: 'FP-03', title: 'dead code if (false)', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nif (false) createHash('md5');" }, expect: { noop: true } },
  { id: 'FP-04', title: 'type declaration file .d.ts', files: { 'a.d.ts': "export type Alg = 'RS256' | 'ES256' | 'MD5';" }, expect: { noLex: true } },
  { id: 'FP-05', title: 'test fixture directory', files: { 'test/fixtures/a.js': "require('crypto').createHash('sha1')" }, expect: { noLex: true } },
  // ---- Correctness / conservative behaviour (should NOT guess) ----
  { id: 'OK-01', title: 'if without else must not resolve', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nlet a = 'sha256';\nif (x) a = 'md5';\ncreateHash(a);" }, expect: { op: null } },
  { id: 'OK-02', title: 'closure write must not resolve', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nlet a = 'sha256';\nfunction f() { a = 'md5'; }\nf();\ncreateHash(a);" }, expect: { op: null } },
  { id: 'OK-03', title: 'record mutated via Object.assign', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nconst o = { alg: 'sha256' };\nObject.assign(o, { alg: 'md5' });\ncreateHash(o.alg);" }, expect: { op: null } },
  { id: 'OK-04', title: 'record mutated via alias passed to function', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nconst o = { alg: 'sha256' };\nconst p = o;\nmutate(p);\ncreateHash(o.alg);" }, expect: { op: null } },
  { id: 'OK-05', title: 'record mutated in for-in loop', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nconst o = { alg: 'sha256' };\nfor (const k in o) o[k] = 'md5';\ncreateHash(o.alg);" }, expect: { op: null } },
  { id: 'OK-06', title: 'loop reassignment of let', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nlet a = 'sha256';\nfor (;;) { createHash(a); a = 'md5'; break; }" }, expect: { op: null } },
  { id: 'OK-07', title: 'let read in loop, written after loop', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nlet a = 'sha256';\nwhile (x) { createHash(a); }\na = 'md5';" }, expect: { op: null } },
  { id: 'OK-08', title: 'getter on record', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nconst o = { get alg() { return 'md5'; } };\ncreateHash(o.alg);" }, expect: { op: null } },
  { id: 'OK-09', title: 'shadowed require', files: { 'a.js': "function require() { return { createHash() {} }; }\nconst c = require('crypto');\nc.createHash('md5');" }, expect: { noop: true } },
  { id: 'OK-10', title: 'let in try/finally reassigned', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nlet a = 'sha256';\ntry { a = 'md5'; } finally {}\ncreateHash(a);" }, expect: { op: null } },
  { id: 'OK-11', title: 'module-level let written by exported setter', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nlet a = 'sha256';\nexport const set = v => { a = v; };\nexport const h = () => createHash(a);" }, expect: { op: null } },
  { id: 'OK-12', title: 'let written inside nested block then read', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nlet a = 'md5';\n{ a = 'sha256'; }\ncreateHash(a);" }, expect: { op: null } },
  { id: 'OK-13', title: 'exported const record mutated in another module', files: { 'cfg.mjs': "export const cfg = { alg: 'sha256' };", 'm.mjs': "import { cfg } from './cfg.mjs';\ncfg.alg = 'md5';", 'a.mjs': "import { createHash } from 'node:crypto';\nimport { cfg } from './cfg.mjs';\ncreateHash(cfg.alg);" }, expect: { op: null } },
  { id: 'OK-14', title: 'imported const string from sibling module', files: { 'c.mjs': "export const A = 'md5';", 'a.mjs': "import { createHash } from 'node:crypto';\nimport { A } from './c.mjs';\ncreateHash(A);" }, expect: { op: 'MD5' } },
  { id: 'OK-15', title: 'imported const via re-export', files: { 'c.mjs': "export const A = 'md5';", 'r.mjs': "export { A } from './c.mjs';", 'a.mjs': "import { createHash } from 'node:crypto';\nimport { A } from './r.mjs';\ncreateHash(A);" }, expect: { op: 'MD5' } },
  { id: 'OK-16', title: 'TS enum member', files: { 'a.ts': "import { createHash } from 'node:crypto';\nenum H { A = 'md5' }\ncreateHash(H.A);" }, expect: { op: 'MD5' } },
  { id: 'OK-17', title: 'TS `as const`', files: { 'a.ts': "import { createHash } from 'node:crypto';\nconst A = 'md5' as const;\ncreateHash(A);" }, expect: { op: 'MD5' } },
  { id: 'OK-18', title: 'non-null assertion', files: { 'a.ts': "import { createHash } from 'node:crypto';\nconst o = { a: 'md5' };\ncreateHash(o.a!);" }, expect: { op: 'MD5' } },
  { id: 'OK-19', title: 'JSX file parse', files: { 'a.jsx': "import { createHash } from 'node:crypto';\nconst X = () => <div>{createHash('md5').digest('hex')}</div>;" }, expect: { op: 'MD5' } },
  { id: 'OK-20', title: 'Unicode-escaped algorithm string', files: { 'a.mjs': "import { createHash } from 'node:crypto';\ncreateHash('\\u006d\\u0064\\u0035');" }, expect: { op: 'MD5', lex: 'MD5' } },
  { id: 'OK-21', title: 'record field overwritten through const alias', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nconst o = { alg: 'sha256' };\nconst p = o;\np.alg = 'md5';\ncreateHash(o.alg);" }, expect: { op: 'MD5' } },
  { id: 'OK-22', title: 'record write after read (order)', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nconst o = { alg: 'md5' };\ncreateHash(o.alg);\no.alg = 'sha256';" }, expect: { op: 'MD5' } },
  { id: 'OK-23', title: 'TS import of ./c.js that is c.ts on disk', files: { 'c.ts': "export const A = 'md5';", 'a.ts': "import { createHash } from 'node:crypto';\nimport { A } from './c.js';\ncreateHash(A);" }, expect: { op: 'MD5' } },
  { id: 'OK-24', title: 'extensionless relative import', files: { 'c.js': "export const A = 'md5';", 'a.mjs': "import { createHash } from 'node:crypto';\nimport { A } from './c';\ncreateHash(A);" }, expect: { op: 'MD5' } },
  { id: 'OK-25', title: 'helper reading module let written later', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nlet v = 'sha256';\nconst h = () => v;\nv = 'md5';\ncreateHash(h());" }, expect: { op: null } },
  { id: 'OK-26', title: 'conditional (ternary) algorithm', files: { 'a.mjs': "import { createHash } from 'node:crypto';\ncreateHash(x ? 'md5' : 'sha256');" }, expect: { op: null } },
  { id: 'OK-27', title: 'if/else join gives possible set', files: { 'a.mjs': "import { createHash } from 'node:crypto';\nlet a;\nif (x) { a = 'md5'; } else { a = 'sha256'; }\ncreateHash(a);" }, expect: { op: null } },
  { id: 'OK-28', title: 'parse error in one file hides its crypto from semantics', files: { 'a.mjs': "import { createHash } from 'node:crypto';\ncreateHash('md5');\nconst = ;" }, expect: { op: 'MD5' } }
];

function familyOf(op) {
  return op.algorithm ?? (op.possibleAlgorithms ? 'possible:' + op.possibleAlgorithms.join('|') : null);
}

function verdict(test, report) {
  const ops = report.operations;
  const lexFamilies = [...new Set(report.findings.map(f => f.algorithm))].sort();
  const e = test.expect;
  if (e.lexCount !== undefined) return report.findings.length === e.lexCount ? 'PASS' : 'FAIL(FN)';
  if (e.noLex) return report.findings.length === 0 ? 'PASS' : 'FAIL(FP)';
  if (e.noop) return ops.length === 0 ? 'PASS' : 'FAIL(FP)';
  if (e.lex && !('op' in e)) return lexFamilies.includes(e.lex) ? 'PASS' : 'FAIL(FN)';
  if ('op' in e) {
    if (e.op === null) {
      if (!ops.length) return 'PASS(no-op)';
      return ops.every(o => o.algorithm === null) ? 'PASS' : 'FAIL(wrong-resolution)';
    }
    if (ops.some(o => o.algorithm === e.op)) return e.lex && !lexFamilies.includes(e.lex) ? 'PARTIAL(lex-miss)' : 'PASS';
    if (ops.length) return 'PARTIAL(op-unresolved)';
    return lexFamilies.length ? 'FAIL(FN; lexical-only)' : 'FAIL(FN; silent)';
  }
  return 'n/a';
}

const root = await mkdtemp(join(tmpdir(), 'cb-probe-'));
const rows = [];
try {
  for (const test of cases) {
    const dir = join(root, test.id);
    for (const [name, content] of Object.entries(test.files)) {
      await mkdir(dirname(join(dir, name)), { recursive: true });
      await writeFile(join(dir, name), content);
    }
    const report = await scan(dir);
    const ops = evaluate(report.operations);
    rows.push({
      id: test.id, title: test.title, verdict: verdict(test, report),
      operations: ops.map(o => `${o.method}:${familyOf(o)}:${o.status}`).join(', ') || '-',
      lexical: [...new Set(report.findings.map(f => f.algorithm))].join(',') || '-',
      filesRead: report.coverage.filesRead, excluded: report.coverage.excludedDirectories,
      semanticSkipped: report.semanticSkipped.map(s => s.reason).join(',') || '-'
    });
  }
} finally {
  await rm(root, { recursive: true, force: true });
}

if (process.argv.includes('--json')) console.log(JSON.stringify(rows, null, 2));
else {
  console.log('| ID | Case | Verdict | Static operations (method:family:status) | Lexical | Read | Excl. | Semantic skip |');
  console.log('|---|---|---|---|---|---|---|---|');
  for (const r of rows) console.log(`| ${r.id} | ${r.title} | ${r.verdict} | ${r.operations} | ${r.lexical} | ${r.filesRead} | ${r.excluded} | ${r.semanticSkipped} |`);
  const tally = rows.reduce((m, r) => (m[r.verdict.split('(')[0]] = (m[r.verdict.split('(')[0]] ?? 0) + 1, m), {});
  console.log('\nTally:', JSON.stringify(tally));
}
