import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { scan } from '../packages/scanner/index.js';
import { scanRestricted } from '../packages/scanner/scan.js';
import { openScope } from '../packages/core/read-source.js';
import { countCallSites } from '../packages/core/call-sites.js';
import { toCbom } from '../packages/reports/cbom.js';
import { summarizeRestrictedScan } from '../packages/agents/scan-summary.js';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const read = (source, file = 'fixture.mts') => {
  const report = analyzeSource(file, source);
  assert.equal(report.status, 'parsed', source);
  return report;
};
const load = (library, body) => "import * as lib from '" + library + "';\n" + body;

test('unread calls, constructors and escaped function values report the library without inventing operations', () => {
  for (const [library, body] of [
    ['crypto-js', 'lib.AES.encrypt(m,k)'],
    ['crypto-js', 'lib[unknown].encrypt(m,k)'],
    ['crypto-js', 'lib.SHA3(m)'],
    ['crypto-js', 'lib.algo.SHA256.create()'],
    ['node-forge', 'lib.md.sha256.create()'],
    ['node-forge', "lib.cipher.createCipher('AES-CBC',k)"],
    ['jws', 'lib.createVerify(o)'],
    ['jsonwebtoken', 'promisify(lib.sign)'],
    ['jose', 'use(lib.calculateJwkThumbprint)'],
    ['jose', 'use(new lib.GeneralEncrypt(p).encrypt)'],
    ['jose', 'new lib.GeneralSign(p)'],
    ['jose', 'use(lib.createRemoteJWKSet)'],
    ['jose', 'use(lib.createLocalJWKSet)'],
    ['jose', 'use(lib.exportJWK)'],
    ['jose', 'new lib.UnsecuredJWT(p)'],
    ['crypto-js', 'lib.lib.WordArray.random(n)'],
    ['crypto-js', 'lib.pad.Iso10126.pad(data,n)'],
    ['crypto-js', 'const f = lib.SHA256; list.map(f)'],
    ['crypto-js', 'const {SHA3=fallback}=lib; SHA3(m)'],
    ['crypto-js', 'const {[name]:f}=lib; f(m)'],
    ['crypto-js', 'lib[name](m)'],
    ['crypto-js', 'lib.enc.Utf8[name](m)'],
    ['crypto-js', 'lib.enc.Utf8.extra(m)'],
    ['crypto-js', 'lib.enc.Utf8.extra'],
    ['crypto-js', 'lib.mode.CBC.createEncryptor(c,iv)'],
    ['node-forge', 'lib.random.getBytesSync(n)'],
    ['node-forge', 'lib.pki.privateKeyFromPem(pem)'],
    ['node-forge', 'lib.md.sha256.a.b.c.d.e.f.g.h.i.create()'],
    ['jsonwebtoken', 'consume({sign:lib.sign})'],
    ['jsonwebtoken', 'const {sign}=lib; list.map(sign)'],
    ['jose', 'const {calculateJwkThumbprint}=lib; use(calculateJwkThumbprint)']
  ]) {
    const result = read(load(library, body));
    assert.deepEqual(result.unsupportedLibraries, [library], body);
    assert.deepEqual(result.operations, [], body);
  }
  // These calls have a static operation contract, so they are reported instead of warned.
  for (const [body, method] of [
    ['await lib.calculateJwkThumbprint(k)', 'calculateJwkThumbprint'],
    ['await new lib.GeneralEncrypt(p).encrypt()', 'GeneralEncrypt.encrypt'],
    ['lib.createRemoteJWKSet(url)', 'createRemoteJWKSet'],
    ['lib.createLocalJWKSet(keys)', 'createLocalJWKSet'],
    ['lib.exportJWK(k)', 'exportJWK']
  ]) {
    const result = read(load('jose', body));
    assert.equal(result.unsupportedLibraries, undefined, body);
    assert.ok(result.operations.length && result.operations.every(item => item.method === method), body);
  }
  const escape = read(load('jws', 'promisify(lib.sign)'));
  assert.deepEqual(escape.unsupportedLibraries, ['jws']);
  assert.equal(escape.escapedCryptoBinding, true);
});

test('non-cryptographic auxiliaries and values do not add a library warning', () => {
  const groups = {
    jsonwebtoken: [
      'lib.decode(t)', 'new lib.JsonWebTokenError(m)',
      'new lib.TokenExpiredError(m,d)', 'new lib.NotBeforeError(m,d)',
      'use(lib.JsonWebTokenError,lib.TokenExpiredError,lib.NotBeforeError)'
    ],
    jws: ['lib.decode(t)', 'lib.isValid(t)', 'use(lib.ALGORITHMS)'],
    jose: ['lib.decodeJwt(t)', 'lib.decodeProtectedHeader(t)', 'lib.base64url.encode(t)',
      'lib.base64url.decode(t)', 'use(lib.errors,lib.errors.JWTExpired,lib.cryptoRuntime)',
      'new lib.errors.JWTExpired(m,p)'],
    'crypto-js': ['lib.lib.WordArray.create(a)', 'use(lib.mode.CBC,lib.pad.Pkcs7,lib.format.Hex)'],
    'node-forge': ['lib.util.createBuffer(b)', 'lib.util.binary.hex.decode(h)',
      'lib.asn1.fromDer(d)', 'lib.asn1.toDer(obj)', 'lib.pem.encode(p)', 'lib.pem.decode(p)',
      "use(lib.pki.oids,lib.pki.oids.rsaEncryption,lib.pki.oids['1.2.840.113549.1.1.1'])"]
  };
  for (const encoder of ['Hex', 'Latin1', 'Utf8', 'Utf16', 'Utf16BE', 'Utf16LE', 'Base64', 'Base64url']) {
    groups['crypto-js'].push('lib.enc.' + encoder + '.parse(s)', 'lib.enc.' + encoder + '.stringify(w)',
      'use(lib.enc.' + encoder + ')');
  }
  for (const format of ['Hex', 'OpenSSL']) groups['crypto-js'].push(
    'lib.format.' + format + '.parse(s)', 'lib.format.' + format + '.stringify(w)', 'use(lib.format.' + format + ')');
  for (const [library, bodies] of Object.entries(groups)) for (const body of bodies) {
    const result = read(load(library, body));
    assert.equal(result.unsupportedLibraries, undefined, body);
    assert.deepEqual(result.operations, [], body);
  }
  assert.equal(read(load('jws', 'use(lib.ALGORITHMS)')).escapedCryptoBinding, true);
  assert.deepEqual(read(load('jsonwebtoken', 'use(lib.decode)')).unsupportedLibraries, ['jsonwebtoken']);
});

test('destructured auxiliaries use selected member paths without hiding unread bindings', () => {
  const safe = [
    ['crypto-js', 'const {CBC}=lib.mode; const o={mode:CBC}'],
    ['crypto-js', 'const {Hex}=lib.enc; lib.SHA256(m).toString(Hex)', 1],
    ['crypto-js', 'const {Hex}=lib.enc; const e=Hex; f(e)'],
    ['crypto-js', 'const {enc}=lib; const {Hex}=enc; f(Hex)'],
    ['crypto-js', 'const {["Hex"]:format}=lib.enc; f(format)'],
    ['crypto-js', 'const {enc:{Hex}}=lib; f(Hex)'],
    ['jose', 'const {encode}=lib.base64url; f(encode)'],
    ['jose', 'const {JWTExpired}=lib.errors; f(JWTExpired)'],
    ['node-forge', 'const {util:{createBuffer}}=lib; f(createBuffer)'],
    ['node-forge', 'const {oids}=lib.pki; f(oids)'],
    ['node-forge', 'const {pki}=lib; pki.rsa.generateKeyPair(2048)', 1]
  ];
  const unread = [
    ['jsonwebtoken', 'const {decode,TokenExpiredError}=lib; f(decode,TokenExpiredError)'],
    ['jws', 'const {ALGORITHMS,decode}=lib; f(ALGORITHMS,decode)'],
    ['crypto-js', 'const {encrypt}=lib.AES'],
    ['crypto-js', 'const {AES}=lib; f(AES)'],
    ['crypto-js', 'const {[x]:a}=lib.mode'],
    ['crypto-js', 'const {...r}=lib.mode'],
    ['crypto-js', 'const {Hex, [x]:a}=lib.enc; f(Hex)'],
    ['crypto-js', 'const {enc:{Hex},AES}=lib; f(Hex,AES)'],
    ['crypto-js', 'const {SHA256,enc:{Hex}}=lib; SHA256(m); f(Hex)'],
    ['jsonwebtoken', 'const {[x]:a}=lib'],
    ['jws', 'const {...r}=lib'],
    ['jose', 'const {[x]:a}=lib.errors'],
    ['jose', 'const {...r}=lib.errors'],
    ['node-forge', 'const {[x]:a}=lib.util'],
    ['node-forge', 'const {...r}=lib.pki.oids']
  ];
  for (const [library, body, count = 0] of safe) {
    const result = read(load(library, body));
    assert.equal(result.unsupportedLibraries, undefined, body);
    assert.equal(result.operations.length, count, body);
  }
  for (const [library, body] of unread) {
    const result = read(load(library, body));
    assert.deepEqual(result.unsupportedLibraries, [library], body);
    assert.deepEqual(result.operations, [], body);
  }
});

test('mutable library destructuring conservatively reports untracked bindings', () => {
  for (const source of [
    "var {AES}=require('crypto-js'); AES.encrypt(m,k)",
    "let {SHA256}=require('crypto-js'); SHA256(m)",
    "var {sign}=require('jsonwebtoken'); sign(p,k,{algorithm:'HS256'})",
    "let {SignJWT}=require('jose'); new SignJWT(p).setProtectedHeader({alg:'RS256'}).sign(k)",
    "import C from 'crypto-js'; let {CBC}=C.mode; CBC.createEncryptor(c,iv)",
    "import C from 'crypto-js'; var {Hex}=C.enc; f(Hex)",
    "import jwt from 'jsonwebtoken'; let {decode}=jwt; f(decode)",
    "import * as lib from 'jws'; var {ALGORITHMS}=lib; f(ALGORITHMS)",
    "import * as lib from 'jose'; let {encode}=lib.base64url; f(encode)",
    "import forge from 'node-forge'; var {oids}=forge.pki; f(oids)",
    "import C from 'crypto-js'; let [first]=C",
    "import C from 'crypto-js'; let {CBC}=C.mode"
  ]) {
    const library = ['crypto-js', 'jsonwebtoken', 'jws', 'jose', 'node-forge'].find(name => source.includes("'" + name + "'"));
    const result = read(source);
    assert.deepEqual(result.unsupportedLibraries, [library], source);
    assert.deepEqual(result.operations, [], source);
  }
  for (const source of [
    "import type C from 'crypto-js'; type T=typeof C.mode",
    "import type C from 'crypto-js'; let {CBC}=C.mode",
    "import C from 'crypto-js'; function f(C){let {SHA256}=C; SHA256(m)}",
    "function f(require){var {AES}=require('crypto-js'); AES.encrypt(m,k)}",
    "const C=require('crypto-js'); var CBC=C.mode.CBC; CBC.createEncryptor(c,iv)"
  ]) assert.equal(read(source).unsupportedLibraries, undefined, source);
});

test('every currently read library operation retains its attribution without a new warning', () => {
  const groups = [
    ['jsonwebtoken', 'sign(p,k); lib.verify(t,k,{algorithms:["RS256"]})', ['sign', 'verify'], ['HMAC', 'RSA']],
    ['jws', 'sign({header:{alg:"ES256"}}); lib.createSign({header:{alg:"RS256"}}); lib.verify(t,"HS256",k)',
      ['sign', 'createSign', 'verify'], ['P-256', 'RSA', 'HMAC']],
    ['node-forge', 'pki.rsa.generateKeyPair(2048)', ['pki.rsa.generateKeyPair'], ['RSA']]
  ];
  for (const [library, body, methods, algorithms] of groups) {
    const result = read(load(library, 'lib.' + body));
    assert.equal(result.unsupportedLibraries, undefined, library);
    assert.deepEqual(result.operations.map(o => o.method), methods);
    assert.deepEqual(result.operations.map(o => o.algorithm), algorithms);
  }
  for (const [method, digest] of [['MD5','MD5'], ['SHA1','SHA-1'], ['SHA224','SHA-224'],
    ['SHA256','SHA-256'], ['SHA384','SHA-384'], ['SHA512','SHA-512']]) {
    for (const [name, algorithms] of [[method, [digest]], ['Hmac' + method, ['HMAC', digest]]]) {
      const result = read(load('crypto-js', 'lib.' + name + '(m,k)'));
      assert.equal(result.unsupportedLibraries, undefined, name);
      assert.deepEqual(result.operations.map(o => o.algorithm), algorithms);
      assert.ok(result.operations.every(o => o.method === name));
    }
  }
  assert.deepEqual(read(load('crypto-js', 'lib.PBKDF2(p,s)')).operations.map(o => o.algorithm), ['PBKDF2']);
  assert.equal(read(load('crypto-js', 'lib.PBKDF2(p,s)')).unsupportedLibraries, undefined);
  for (const method of ['jwtVerify','compactVerify','flattenedVerify','generalVerify',
    'jwtDecrypt','compactDecrypt','flattenedDecrypt','generalDecrypt',
    'importJWK','importSPKI','importPKCS8','importX509','generateKeyPair','generateSecret']) {
    const result = read(load('jose', 'lib.' + method + '(a,b)'));
    assert.equal(result.unsupportedLibraries, undefined, method);
    assert.ok(result.operations.length > 0, method);
    assert.ok(result.operations.every(o => o.method === method), method);
  }
});

test('supported import and alias forms preserve operations and expose unread calls', () => {
  for (const [source, count] of [
    ["import C from 'crypto-js'; C.SHA256(m); C.SHA3(m)", 1],
    ["import * as C from 'crypto-js'; C.SHA256(m); C.SHA3(m)", 1],
    ["import { SHA256 as hash, SHA3 as other } from 'crypto-js'; hash(m); other(m)", 1],
    ["import C = require('crypto-js'); C.SHA256(m); C.SHA3(m)", 1],
    ["const C = require('crypto-js'); C.SHA256(m); C.SHA3(m)", 1],
    ["const C = await import('crypto-js'); C.SHA256(m); C.SHA3(m)", 1],
    ["const { SHA256, SHA3 } = require('crypto-js'); SHA256(m); SHA3(m)", 1],
    ["const { SHA256, SHA3 } = await import('crypto-js'); SHA256(m); SHA3(m)", 1],
    ["require('crypto-js').SHA256(m); require('crypto-js').AES.encrypt(m,k)", 1],
    ["(await import('crypto-js')).SHA256(m); (await import('crypto-js')).SHA3(m)", 1],
    ["import C from 'crypto-js'; const hash=C.SHA256; hash(m); const A=C.AES; A.encrypt(m,k)", 1],
    ["import C from 'crypto-js'; const {AES:{encrypt}}=C; encrypt(m,k)", 0],
    ["import C from 'crypto-js'; C['SHA256'](m); C['AES']['encrypt'](m,k)", 1],
    ["import C from 'crypto-js'; const A=C.AES; const {encrypt}=A; encrypt(m,k)", 0]
  ]) {
    const result = read(source);
    assert.deepEqual(result.unsupportedLibraries, ['crypto-js'], source);
    assert.equal(result.operations.length, count, source);
    assert.ok(result.operations.every(o => o.algorithm === 'SHA-256'), source);
  }
  for (const source of [
    "import C from 'crypto-js'; const hash=C.SHA256; hash(m)",
    "const {SHA256}=require('crypto-js'); SHA256(m)",
    "const hash=require('crypto-js').SHA256; hash(m)",
    "const C=await import('crypto-js'); const {SHA256}=C; SHA256(m)",
    "import forge from 'node-forge'; const {pki}=forge; pki.rsa.generateKeyPair(2048)"
  ]) {
    const result = read(source);
    assert.equal(result.operations.length, 1, source);
    assert.equal(result.unsupportedLibraries, undefined, source);
  }
});

test('only a builder whose terminal produced an operation is covered', () => {
  for (const builder of ['SignJWT','CompactSign','FlattenedSign','EncryptJWT','CompactEncrypt','FlattenedEncrypt']) {
    const sign = builder.includes('Sign');
    const method = sign ? 'sign' : 'encrypt';
    const header = sign ? "{alg:'RS256'}" : "{alg:'dir',enc:'A128GCM'}";
    for (const body of [
      'new lib.' + builder + '(p).setProtectedHeader(' + header + ').' + method + '(k)',
      'const b = new lib.' + builder + '(p).setProtectedHeader(' + header + '); b.' + method + '(k)',
      'const b = new lib.' + builder + '(p).setProtectedHeader(' + header + '); (b!).' + method + '(k)'
    ]) {
      const result = read(load('jose', body));
      assert.equal(result.unsupportedLibraries, undefined, body);
      assert.ok(result.operations.length > 0, body);
      assert.ok(result.operations.every(o => o.method === builder + '.' + method));
    }
    for (const body of [
      'new lib.' + builder + '(p)',
      'const b = new lib.' + builder + '(p); use(b); b.' + method + '(k)',
      'const b = new lib.' + builder + '(p); b.' + method + '(k); b.' + method + '(k)',
      'new lib.' + builder + '(p).unread().' + method + '(k)'
    ]) {
      const result = read(load('jose', body));
      assert.deepEqual(result.unsupportedLibraries, ['jose'], body);
      assert.deepEqual(result.operations, [], body);
    }
  }
  const mixed = read(load('jose', "new lib.SignJWT(p).sign(k); new lib.SignJWT(p)"));
  assert.deepEqual(mixed.unsupportedLibraries, ['jose']);
  assert.equal(mixed.operations.length, 1);
});

test('type positions, unused imports, local receivers and result methods add no warning', () => {
  for (const [file, source] of [
    ['a.ts', "import type C from 'crypto-js'; type A = typeof C.SHA3"],
    ['a.ts', "import {type SHA3} from 'crypto-js'; type A = typeof SHA3"],
    ['a.ts', "import C from 'crypto-js'; type A = typeof C.SHA3; const a = value as typeof C.SHA3"],
    ['a.ts', "import {SHA3} from 'crypto-js'; export type {SHA3}"],
    ['a.d.ts', "import C from 'crypto-js'; declare const a: typeof C.SHA3"],
    ['a.ts', "declare module 'x' { import C from 'crypto-js'; C.SHA3(m) }"],
    ['a.ts', "import {SHA3} from 'crypto-js';"],
    ['a.ts', "import C from 'crypto-js'; function f(C) { C.AES.encrypt(m,k) }"],
    ['a.ts', "const C={AES:{encrypt(){}}}; C.AES.encrypt(m,k)"],
    ['a.js', "function f(require){const C=require('crypto-js'); C.SHA3(m)}"],
    ['a.js', "const require = fake; require('crypto-js').SHA3(m)"],
    ['a.js', "const C=require('crypto-js'); // C.SHA3(m)\nconst s='C.AES.encrypt(m,k)'"],
    ['a.js', "const C=require('crypto-js'); C.SHA256(m).toString()"],
    ['a.js', "const C=require('crypto-js'); const result=C.SHA256(m); result.toString()"],
    ['a.js', "import jwt from 'jsonwebtoken'; use(jwt); export default jwt"],
    ['a.js', "import C from 'crypto-js'; const A=C.enc.Utf8; A.parse(s)"],
    ['a.js', "import jwt from 'jsonwebtoken'; const {['decode']:d}=jwt; d(t)"],
    ['a.js', "const C=require('crypto-js'); if(false) C.SHA3(m)"]
  ]) assert.equal(read(source, file).unsupportedLibraries, undefined, source);
});

test('scan, restricted scan, CLI and CBOM keep real operations while reporting unread calls', async t => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-library-gaps-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(join(root, 'package.json'), '{"name":"library-gap-fixture","version":"1.0.0","private":true}');
  const file = join(root, 'index.js');
  const run = expected => {
    const result = spawnSync(process.execPath, [cli, 'scan', root],
      { encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024 });
    assert.ifError(result.error);
    assert.equal(result.status, expected, result.stderr || result.stdout);
    return JSON.parse(result.stdout);
  };
  await writeFile(file, "const C=require('crypto-js'); C.AES.encrypt(m,k);");
  const entry = {file:'index.js',reason:'crypto-library-unsupported',libraries:['crypto-js']};
  const unknown = run(2);
  assert.deepEqual(unknown.semanticSkipped, [entry]);
  assert.deepEqual(unknown.operations, []);
  await writeFile(file, "const C=require('crypto-js'); C.SHA256(m);\n");
  const before = run(0);
  assert.deepEqual(before.semanticSkipped, []);
  await writeFile(file, "const C=require('crypto-js'); C.SHA256(m);\nC.AES.encrypt(m,k);");
  const normal = await scan(root);
  const restricted = await scanRestricted(await openScope(root));
  const after = run(2);
  for (const report of [normal, restricted, after]) {
    assert.deepEqual(report.semanticSkipped, [entry]);
    assert.deepEqual(report.operations.map(o => [o.library,o.method,o.algorithm]), [['crypto-js','SHA256','SHA-256']]);
    assert.equal(countCallSites(report.operations), 1);
  }
  assert.deepEqual(after.operations, before.operations);
  assert.equal(after.callSites, before.callSites);
  assert.deepEqual(toCbom(after).components, toCbom(before).components);
  assert.equal(toCbom(after).properties.find(p => p.name === 'cryptobridge:coverage').value, 'incomplete or unknown');
  const summary = summarizeRestrictedScan(restricted);
  assert.equal(summary.coverage.analysisIncomplete, true);
  assert.equal(summary.coverage.semanticSkips, 1);
  assert.equal(summary.counts.callSites, 1);
});
