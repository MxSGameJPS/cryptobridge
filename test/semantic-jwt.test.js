import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { evaluate } from '../packages/policy/index.js';
import { blockedOperations } from '../packages/policy/custom.js';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';

function analyze(source) {
  const result = analyzeSource('auth.mjs', source);
  assert.equal(result.status, 'parsed');
  return result.operations;
}

const jwt = "import jwt from 'jsonwebtoken';\n";

test('review CB-03 identifies unsecured JWT configuration and verification allowlists', () => {
  const result = analyze(jwt + [
    "jwt.sign(p, '', { algorithm: 'none' });",
    "jwt.verify(t, k, { algorithms: ['none', 'HS256'] });",
    "jwt.sign(p, k, { algorithm: 'HS256' });",
    "jwt.sign(p, k, { algorithm: 'HS384' });",
    "jwt.sign(p, k, { algorithm: 'HS512' });",
    "jwt.sign(p, k, { algorithm: 'ES384' });",
    "jwt.sign(p, k, { algorithm: 'ES512' });"
  ].join('\n'));
  assert.deepEqual(result.map(item => item.algorithm), ['none', 'none', 'HMAC', 'HMAC', 'HMAC', 'HMAC', 'P-384', 'P-521']);
  assert.equal(result[0].algorithmRole, undefined);
  assert.equal(result[1].algorithmRole, 'allowlist');
  assert.equal(result[2].algorithmRole, 'allowlist');
  assert.equal(blockedOperations(evaluate(result)).length, 2);
  const report = { schemaVersion: '1.1', operations: result };
  const bom = toCbom(report);
  assert.ok(!bom.components.some(item => item.name === 'none'));
  assert.equal(bom.properties.find(item => item.name === 'cryptobridge:unsigned-jose-evidence').value, '2');
  assert.match(toCbomXml(report), /cryptobridge:unsigned-jose-evidence/);
});

test('review CB-03 distinguishes signing defaults from unknown options and header overrides', () => {
  const result = analyze(jwt + [
    "jwt.sign(p, k);",
    "jwt.sign(p, k, {});",
    "jwt.sign(p, k, { expiresIn: '1h' });",
    "jwt.sign(p, k, { algorithm: 'HS256', header: { alg: 'RS256' } });",
    "jwt.sign(p, k, { header: { alg: 'none' } });",
    "jwt.sign(p, k, dynamic);",
    "jwt.sign(p, k, { algorithm: 'HS256', ...dynamic });",
    "jwt.sign(p, k, { algorithm: 'HS256', header: dynamic });",
    "jwt.sign(p, k, { algorithm: 'HS256', algorithm: 'RS256' });",
    "jwt.sign(p, k, { algorithm: 'hs256' });",
    "jwt.sign(p, k, { algorithm: 'ed25519' });",
    "jwt.verify(t, k);"
  ].join('\n'));
  assert.deepEqual(result.map(item => item.algorithm),
    ['HMAC', 'HMAC', 'HMAC', 'RSA', 'none', null, null, null, null, null, null, null]);
});

test('review CB-03 recognizes selected jose signing chains, imports and verification options', () => {
  const result = analyze([
    "import { SignJWT as Builder, CompactSign, importJWK, jwtVerify } from 'jose';",
    "import * as j from 'jose';",
    "await new Builder(p).setProtectedHeader({ alg: 'RS256' }).sign(k);",
    "await new j.SignJWT(p).setIssuedAt().setProtectedHeader({ alg: 'ES384' }).sign(k);",
    "await new CompactSign(bytes).setProtectedHeader({ alg: 'HS512' }).sign(k);",
    "await importJWK(jwk, 'ES512');",
    "await j.importJWK({ kty: 'RSA', alg: 'RS256' });",
    "await jwtVerify(t, k, { algorithms: ['RS256', 'HS256'] });",
    "await j.jwtVerify(t, k);"
  ].join('\n'));
  assert.deepEqual(result.map(item => item.algorithm), ['RSA', 'P-384', 'HMAC', 'P-521', 'RSA', 'RSA', 'HMAC', null]);
  assert.ok(result.slice(0, 3).every(item => item.purpose === 'signature' && item.library === 'jose'));
  assert.equal(result[3].purpose, 'key-import');
  assert.equal(result[5].algorithmRole, 'allowlist');
});

test('jose attribution does not guess generic EdDSA, dynamic headers or unrelated builders', () => {
  const result = analyze([
    "import { SignJWT } from 'jose';",
    "await new SignJWT(p).setProtectedHeader({ alg: 'EdDSA' }).sign(k);",
    "await new SignJWT(p).setProtectedHeader({ alg: 'RS256', ...dynamic }).sign(k);",
    "await new SignJWT(p).setProtectedHeader({ alg: 'RS256', alg: 'HS256' }).sign(k);",
    "await new SignJWT(p).setProtectedHeader(header).sign(k);",
    "await new SignJWT(p).sign(k);",
    "await new SignJWT(p).setProtectedHeader({ alg: 'RS256' });",
    "function f(SignJWT) { return new SignJWT(p).setProtectedHeader({ alg: 'RS256' }).sign(k); }"
  ].join('\n'));
  assert.deepEqual(result.map(item => item.algorithm), [null, null, null, null, null]);
});

test('local single-use JOSE builders preserve literal protected header evidence', () => {
  const result = analyze([
    "import { SignJWT as Builder, CompactSign } from 'jose';",
    "import * as j from 'jose';",
    "const first = new Builder(p).setProtectedHeader({ alg: 'RS256' });",
    "await first.sign(k);",
    "const second = new j.SignJWT(p);",
    "await second.setIssuedAt().setProtectedHeader({ alg: 'ES384' }).sign(k);",
    "const third = new CompactSign(bytes).setProtectedHeader({ alg: 'HS512' });",
    "const signed = await third.sign(k);",
    "async function local() { const item = new Builder(p).setProtectedHeader({ alg: 'ES512' }); return item.sign(k); }"
  ].join('\n'));
  assert.deepEqual(result.map(item => [item.method, item.algorithm]), [
    ['SignJWT.sign', 'RSA'], ['SignJWT.sign', 'P-384'],
    ['CompactSign.sign', 'HMAC'], ['SignJWT.sign', 'P-521']
  ]);
  assert.ok(result.every(item => item.purpose === 'signature' && item.library === 'jose'));
});

test('local JOSE builders do not infer headers from earlier mutable or ambiguous values', () => {
  const result = analyze([
    "import { SignJWT } from 'jose';",
    "const header = { alg: 'HS256' };",
    "const a = new SignJWT(p).setProtectedHeader(header);",
    "header.alg = 'RS256';",
    "await a.sign(k);",
    "const b = new SignJWT(p).setProtectedHeader({ alg: 'HS256', ...options });",
    "await b.sign(k);",
    "const c = new SignJWT(p).setProtectedHeader({ alg: 'RS256', alg: 'HS256' });",
    "await c.sign(k);",
    "const d = new SignJWT(p);",
    "await d.sign(k);",
    "const e = new SignJWT(p).setProtectedHeader({ alg: 'EdDSA' });",
    "await e.sign(k);"
  ].join('\n'));
  assert.deepEqual(result.map(item => item.algorithm), [null, null, null, null, null]);
});

test('local JOSE builder attribution declines escapes, extra uses, captures and shadowing', () => {
  const result = analyze([
    "import { SignJWT } from 'jose';",
    "const a = new SignJWT(p).setProtectedHeader({ alg: 'RS256' });",
    "escape(a); await a.sign(k);",
    "const b = new SignJWT(p).setProtectedHeader({ alg: 'RS256' });",
    "b.sign = other; await b.sign(k);",
    "const c = new SignJWT(p).setProtectedHeader({ alg: 'RS256' });",
    "const alias = c; await alias.sign(k);",
    "const d = new SignJWT(p).setProtectedHeader({ alg: 'RS256' });",
    "const capture = () => d.sign(k);",
    "const e = new SignJWT(p).setProtectedHeader({ alg: 'RS256' });",
    "while (condition) await e.sign(k);",
    "export const f = new SignJWT(p).setProtectedHeader({ alg: 'RS256' });",
    "await f.sign(k);",
    "let g = new SignJWT(p).setProtectedHeader({ alg: 'RS256' });",
    "await g.sign(k);",
    "const h = new SignJWT(p).setProtectedHeader({ alg: 'RS256' });",
    "await h.setProtectedHeader({ alg: 'HS256' }).sign(k);",
    "function shadow(SignJWT) { const x = new SignJWT(p).setProtectedHeader({ alg: 'RS256' }); return x.sign(k); }"
  ].join('\n'));
  assert.deepEqual(result, []);
});


test('JWT and JOSE resolve single-use local verification options and algorithm arrays', () => {
  const source = jwt + "import { jwtVerify, compactVerify, flattenedVerify, generalVerify } from 'jose';\n";
  for (const method of ['jwt.verify', 'jwtVerify', 'compactVerify', 'flattenedVerify', 'generalVerify']) {
    for (const body of [
      "const options = { algorithms: ['RS256', 'HS256'] }; await " + method + "(t, k, options);",
      "const algorithms = ['RS256', 'HS256']; await " + method + "(t, k, { algorithms });",
      "const list = ['RS256', 'HS256']; const options = { algorithms: list }; await " + method + "(t, k, options);"
    ]) {
      const result = analyze(source + body);
      assert.deepEqual(result.map(item => item.algorithm), ['RSA', 'HMAC'], body);
      assert.ok(result.every(item => item.purpose === 'verification' && item.algorithmRole === 'allowlist'));
    }
  }
});

test('JWT and JOSE verification allowlists decline escaped, mutable and ambiguous options', () => {
  const source = jwt + "import { jwtVerify } from 'jose';\n";
  for (const method of ['jwt.verify', 'jwtVerify']) {
    for (const body of [
      "let options = { algorithms: ['RS256'] }; await " + method + "(t, k, options);",
      "const options = { algorithms: ['RS256'] }; options.algorithms = ['HS256']; await " + method + "(t, k, options);",
      "const options = { algorithms: ['RS256'] }; escape(options); await " + method + "(t, k, options);",
      "const algorithms = ['RS256']; algorithms.push('HS256'); await " + method + "(t, k, { algorithms });",
      "const algorithms = ['RS256']; escape(algorithms); await " + method + "(t, k, { algorithms });",
      "const options = { algorithms: ['RS256'], ...dynamic }; await " + method + "(t, k, options);",
      "const options = { algorithms: ['RS256'], algorithms: ['HS256'] }; await " + method + "(t, k, options);",
      "const options = { algorithms: ['RS256'], issuer: 'a', issuer: 'b' }; await " + method + "(t, k, options);",
      "const options = { algorithms: [] }; await " + method + "(t, k, options);",
      "const options = { algorithms: list }; await " + method + "(t, k, options);",
      "const options = { algorithms: ['RS256'] }; async function f() { await " + method + "(t, k, options); }",
      "await " + method + "(t, k, { algorithms: ['rs256'] });"
    ]) {
      const result = analyze(source + body);
      assert.deepEqual(result.map(item => item.algorithm), [null], body);
      assert.equal(result[0].algorithmRole, 'allowlist');
    }
    const mixed = analyze(source + "const options = { algorithms: ['RS256', ...dynamic] }; await " + method + "(t, k, options);");
    assert.deepEqual(mixed.map(item => item.algorithm), ['RSA', null]);
  }
});

test('FlattenedSign supports bounded protected-header chains without accepting JWT-only setters', () => {
  const source = "import { FlattenedSign as Builder, CompactSign } from 'jose'; import * as j from 'jose';\n";
  const result = analyze(source + [
    "await new Builder(bytes).setProtectedHeader({ alg: 'RS256' }).sign(k);",
    "const b = new j.FlattenedSign(bytes).setProtectedHeader({ alg: 'ES384' }); await b.sign(k);",
    "await new Builder(bytes).setProtectedHeader({ alg: 'HS512' }).sign(k);",
    "await new Builder(bytes).setProtectedHeader({ alg: 'EdDSA' }).sign(k);",
    "await new Builder(bytes).setProtectedHeader({ alg: 'RS256', ...dynamic }).sign(k);",
    "await new Builder(bytes).setProtectedHeader({ alg: 'RS256' }).setUnprotectedHeader(other).sign(k);",
    "await new Builder(bytes).setIssuer('x').setProtectedHeader({ alg: 'RS256' }).sign(k);",
    "await new CompactSign(bytes).setIssuer('x').setProtectedHeader({ alg: 'RS256' }).sign(k);"
  ].join('\n'));
  assert.deepEqual(result.map(item => [item.method, item.algorithm]), [
    ['FlattenedSign.sign', 'RSA'], ['FlattenedSign.sign', 'P-384'],
    ['FlattenedSign.sign', 'HMAC'], ['FlattenedSign.sign', null], ['FlattenedSign.sign', null]
  ]);
  const report = { schemaVersion: '1.1', operations: evaluate([
    ...result,
    ...analyze(jwt + "const options = { algorithms: ['none', 'RS256'] }; jwt.verify(t, k, options);")
  ]) };
  assert.equal(blockedOperations(report.operations).length, 1);
  assert.equal(report.operations.at(-2).algorithmRole, 'allowlist');
  const bom = toCbom(report);
  assert.equal(bom.properties.find(item => item.name === 'cryptobridge:unsigned-jose-evidence').value, '1');
  assert.equal(bom.components.filter(item => item.name === 'RSA').length, 2);
});


test('JOSE verification options coexist with native ordered values', () => {
  const result = analyze([
    "import { createHash } from 'node:crypto';",
    "import { jwtVerify } from 'jose';",
    "let algorithm = 'sha256';",
    "createHash(algorithm);",
    "algorithm = 'sha512';",
    "createHash(algorithm);",
    "const record = { digest: 'md5' };",
    "createHash(record.digest);",
    "createHash(record.digest);",
    "const algorithms = ['RS256', 'HS256'];",
    "const options = { algorithms };",
    "await jwtVerify(token, key, options);"
  ].join('\n'));
  assert.deepEqual(result.map(item => item.algorithm), ['SHA-256', 'SHA-512', 'MD5', 'MD5', 'RSA', 'HMAC']);
  assert.ok(result.slice(4).every(item => item.algorithmRole === 'allowlist'));
});
