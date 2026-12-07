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
