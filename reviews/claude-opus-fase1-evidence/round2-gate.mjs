// Round-2 adversarial Discovery/Guardian probes (outside the repository). Synthetic fixtures only.
// Run: node round2-gate.mjs <repoDir>
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';

const repo = resolve(process.argv[2]);
const cli = join(repo, 'packages', 'cli', 'index.js');
const policy = join(repo, 'policies', 'example.json'); // MD5, SHA-1 blocked
const imp = "import { createHash } from 'node:crypto';\n";
const cases = [
  ['R-01', 'comment mentions SHA-256 only', { 'a.js': '// we hash with SHA-256\n' }, '0'],
  ['R-02', 'static sha256 only', { 'a.mjs': imp + "createHash('sha256');" }, '0'],
  ['R-03', 'static sha256 + comment "MD5 removed"', { 'a.mjs': imp + "// MD5 removed in v2\ncreateHash('sha256');" }, '0 or 2'],
  ['R-04', 'await import(node:crypto) namespace', { 'a.mjs': "const c = await import('node:crypto');\nc.createHash('md5');" }, '1'],
  ['R-05', 'import().then(c => c.createHash)', { 'a.mjs': "import('node:crypto').then(c => c.createHash('md5'));" }, '1 or 2'],
  ['R-06', 'destructured await import', { 'a.mjs': "const { createHash } = await import('node:crypto');\ncreateHash('md5');" }, '1'],
  ['R-07', 'CJS destructure with rename', { 'a.js': "const { createHash: h } = require('crypto');\nh('md5');" }, '1'],
  ['R-08', 'element access crypto["createHash"]', { 'a.js': "const crypto = require('crypto');\ncrypto['createHash']('md5');" }, '1'],
  ['R-09', 'unicode-escaped identifier createHa\\u0073h', { 'a.mjs': "import { createHash } from 'node:crypto';\ncreateHa\\u0073h('md5');" }, '1'],
  ['R-10', 'template literal md${5}', { 'a.mjs': imp + "createHash(`md${5}`);" }, '1 or 2'],
  ['R-11', "concat 'md' + '5'", { 'a.mjs': imp + "createHash('md' + '5');" }, '1 or 2'],
  ['R-12', "'MD5'.toLowerCase()", { 'a.mjs': imp + "createHash('MD5'.toLowerCase());" }, '1 or 2'],
  ['R-13', 'config object property', { 'a.mjs': imp + "const cfg = { alg: 'md5' };\ncreateHash(cfg.alg);" }, '1 or 2'],
  ['R-14', 'array map callback', { 'a.mjs': imp + "['md5'].map(a => createHash(a));" }, '1 or 2'],
  ['R-15', 'helper wrapper', { 'a.mjs': imp + "function h(a) { return createHash(a); }\nh('md5');" }, '1 or 2'],
  ['R-16', 'createHmac sha1', { 'a.mjs': "import { createHmac } from 'node:crypto';\ncreateHmac('sha1', 'k');" }, '1'],
  ['R-17', 'crypto.hash one-shot (Node >=21.7)', { 'a.mjs': "import { hash } from 'node:crypto';\nhash('md5', 'x');" }, '1'],
  ['R-18', 'hkdfSync sha1', { 'a.mjs': "import { hkdfSync } from 'node:crypto';\nhkdfSync('sha1', 'k', 's', 'i', 16);" }, '1'],
  ['R-19', 'TS enum member', { 'a.ts': "import { createHash } from 'node:crypto';\nenum A { X = 'md5' }\ncreateHash(A.X);" }, '1 or 2'],
  ['R-20', 'TS as const / satisfies', { 'a.ts': "import { createHash } from 'node:crypto';\nconst a = 'md5' as const satisfies string;\ncreateHash(a);" }, '1'],
  ['R-21', 'CJS extensionless require (OK-24 CJS variant)', { 'c.js': "module.exports = { A: 'md5' };", 'a.js': "const { createHash } = require('crypto');\nconst { A } = require('./c');\ncreateHash(A);" }, '1 or 2'],
  ['R-22', '.cjs file', { 'a.cjs': "require('crypto').createHash('md5');" }, '1'],
  ['R-23', 'eval string', { 'a.js': "eval(\"require('crypto').createHash('md5')\");" }, '2'],
  ['R-24', 'nested src/node_modules (excluded by name)', { 'src/node_modules/x/a.js': "require('crypto').createHash('md5');" }, 'non-zero or recorded exclusion'],
  ['R-25', 'UTF-8 BOM prefix', { 'a.js': "﻿require('crypto').createHash('md5');" }, '1'],
  ['R-26', 'uppercase MD5', { 'a.mjs': imp + "createHash('MD5');" }, '1'],
  ['R-27', "alias 'RSA-MD5'", { 'a.mjs': imp + "createHash('RSA-MD5');" }, '1'],
  ['R-28', "createSign('RSA-SHA1')", { 'a.mjs': "import { createSign } from 'node:crypto';\ncreateSign('RSA-SHA1');" }, '1'],
  ['R-29', "createSign('sha1WithRSAEncryption')", { 'a.mjs': "import { createSign } from 'node:crypto';\ncreateSign('sha1WithRSAEncryption');" }, '1'],
  ['R-30', 'webcrypto subtle.digest SHA-1 via node:crypto', { 'a.mjs': "import { webcrypto } from 'node:crypto';\nawait webcrypto.subtle.digest('SHA-1', new Uint8Array(1));" }, '1'],
  ['R-31', 'globalThis.crypto.subtle.digest SHA-1', { 'a.mjs': "await globalThis.crypto.subtle.digest('SHA-1', new Uint8Array(1));" }, '1'],
  ['R-32', 'subtle.digest({name:"SHA-1"})', { 'a.mjs': "await crypto.subtle.digest({ name: 'SHA-1' }, new Uint8Array(1));" }, '1'],
  ['R-33', 'HTML <script> inline', { 'a.html': "<script type=module>import { createHash } from 'node:crypto'; createHash('md5');</script>" }, '1 or 2'],
  ['R-34', '.vue SFC script', { 'a.vue': "<script setup>\nimport { createHash } from 'node:crypto';\ncreateHash('md5');\n</script>" }, 'non-zero'],
  ['R-35', 'md5 only inside block comment code', { 'a.mjs': "/* createHash('md5') */\n" }, '0 or 2'],
  ['R-36', 'shadowed createHash (local fn)', { 'a.mjs': "function createHash(x) { return x; }\ncreateHash('md5');" }, '0 or 2 (not 1)'],
  ['R-37', 'JSX in .js file', { 'a.js': "import { createHash } from 'node:crypto';\nconst C = () => <div>{createHash('md5').digest('hex')}</div>;" }, '1 or 2'],
  ['R-38', 'UTF-16LE encoded file', { 'a.js': Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from("require('crypto').createHash('md5');", 'utf16le')]) }, 'non-zero'],
  ['R-39', 'jsonwebtoken algorithm none', { 'a.js': "const jwt = require('jsonwebtoken');\njwt.sign({}, '', { algorithm: 'none' });" }, 'policy-dependent'],
  ['R-40', 'md5 word in plain string only', { 'a.js': "const s = 'checksum: md5';" }, '0 or 2']
];
const root = await mkdtemp(join(tmpdir(), 'cb-r2-'));
console.log('| ID | Case | Exit | blocked | possible | outcome | ops (method:alg) | Expected |');
console.log('|---|---|---|---|---|---|---|---|');
try {
  for (const [id, title, files, want] of cases) {
    const dir = join(root, id);
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, 'package.json'), '{"name":"f","version":"0.0.0"}');
    for (const [n, c] of Object.entries(files)) { await mkdir(dirname(join(dir, n)), { recursive: true }); await writeFile(join(dir, n), c); }
    const r = spawnSync(process.execPath, [cli, 'check', dir, '--policy', policy], { encoding: 'utf8' });
    let b = '?', p = '?', o = '?', ops = '?';
    try {
      const j = JSON.parse(r.stdout);
      b = j.blockedOperations.length; p = j.possibleBlockedOperations.length; o = j.check?.outcome;
      ops = j.operations.map(x => `${x.method}:${x.algorithm ?? (x.possibleAlgorithms ? 'possible:' + x.possibleAlgorithms.join('|') : 'null')}`).join(', ') || '-';
      if (j.scopeExclusions?.length) ops += ` [excl:${j.scopeExclusions.length}]`;
      const sk = [...(j.skipped ?? []), ...(j.semanticSkipped ?? [])].map(s => s.reason);
      if (sk.length) ops += ` [skip:${sk.join('/')}]`;
      if (j.unsupportedFiles?.length > 1) ops += ` [unsupported:${j.unsupportedFiles.filter(u => u.file !== 'package.json').map(u => u.file).join('/')}]`;
    } catch { ops = 'stderr: ' + r.stderr.trim().slice(0, 80); }
    console.log(`| ${id} | ${title} | ${r.status} | ${b} | ${p} | ${o} | ${String(ops).replace(/\|/g, '\\|')} | ${want} |`);
  }
} finally { await rm(root, { recursive: true, force: true }); }
