import { migrationWorklist } from '../packages/migration/evidence.js';
import { compareReports } from '../packages/reports/diff.js';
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


test('JWE builders distinguish key management from content encryption and retain AES sizes', () => {
  const source = "import { CompactEncrypt, EncryptJWT, FlattenedEncrypt } from 'jose';\n";
  for (const builder of ['CompactEncrypt', 'EncryptJWT', 'FlattenedEncrypt']) {
    for (const [alg, enc, expected] of [
      ['RSA-OAEP', 'A128GCM', [['RSA', undefined], ['AES-GCM', '128']]],
      ['RSA-OAEP-256', 'A192GCM', [['RSA', undefined], ['AES-GCM', '192']]],
      ['A256KW', 'A256GCM', [['AES-KW', '256'], ['AES-GCM', '256']]],
      ['A128GCMKW', 'A256GCM', [['AES-GCM', '128'], ['AES-GCM', '256']]],
      ['dir', 'A128GCM', [[null, undefined], ['AES-GCM', '128']]],
      ['ECDH-ES', 'A128CBC-HS512', [[null, undefined], [null, undefined]]],
      ['A128GCM', 'A128KW', [[null, undefined], [null, undefined]]],
      ['rsa-oaep', 'a128gcm', [[null, undefined], [null, undefined]]]
    ]) {
      const header = JSON.stringify({ alg, enc });
      for (const body of [
        "await new " + builder + "(payload).setProtectedHeader(" + header + ").encrypt(key);",
        "const item = new " + builder + "(payload).setProtectedHeader(" + header + "); await item.encrypt(key);"
      ]) {
        const result = analyze(source + body);
        assert.deepEqual(result.map(item => [item.algorithm, item.parameters?.parameterSetIdentifier]), expected, body);
        assert.deepEqual(result.map(item => item.purpose), ['key-management', 'encryption']);
        assert.ok(result.every(item => item.algorithmRole === undefined));
      }
    }
  }
});

test('JWE decrypt allowlists keep domains and purposes separate', () => {
  const source = "import { compactDecrypt, flattenedDecrypt, generalDecrypt, jwtDecrypt } from 'jose';\n";
  for (const method of ['compactDecrypt', 'flattenedDecrypt', 'generalDecrypt', 'jwtDecrypt']) {
    const result = analyze(source + "const keys = ['A128KW', 'RSA-OAEP-256']; const options = { keyManagementAlgorithms: keys, contentEncryptionAlgorithms: ['A256GCM'] }; await " + method + "(token, key, options);");
    assert.deepEqual(result.map(item => [item.algorithm, item.purpose, item.parameters?.parameterSetIdentifier]), [
      ['AES-KW', 'key-management', '128'], ['RSA', 'key-management', undefined], ['AES-GCM', 'decryption', '256']
    ]);
    assert.ok(result.every(item => item.algorithmRole === 'allowlist'));
    for (const body of [
      method + "(token, key);",
      method + "(token, key, { keyManagementAlgorithms: ['A128GCM'], contentEncryptionAlgorithms: ['A128KW'] });",
      method + "(token, key, { ...options });",
      method + "(...args);"
    ]) {
      const unknown = analyze(source + body);
      assert.deepEqual(unknown.map(item => [item.algorithm, item.purpose]), [[null, 'key-management'], [null, 'decryption']]);
      assert.ok(unknown.every(item => item.algorithmRole === 'allowlist'));
    }
  }
});

test('JWE attribution rejects ambiguous headers and preserves contextual CBOM assets', () => {
  const source = "import { CompactEncrypt, EncryptJWT, FlattenedEncrypt, jwtDecrypt } from 'jose';\n";
  for (const header of ["dynamic", "{ alg: 'A128KW', enc: 'A256GCM', ...extra }", "{ alg: 'A128KW', alg: 'RSA-OAEP', enc: 'A256GCM' }"]) {
    const result = analyze(source + "new CompactEncrypt(payload).setProtectedHeader(" + header + ").encrypt(key);");
    assert.deepEqual(result.map(item => item.algorithm), [null, null]);
  }
  assert.deepEqual(analyze(source + "function f(CompactEncrypt) { return new CompactEncrypt(payload).setProtectedHeader({ alg: 'A128KW', enc: 'A128GCM' }).encrypt(key); }"), []);
  const result = analyze(source + [
    "new EncryptJWT(payload).setIssuedAt().setProtectedHeader({ alg: 'A128GCMKW', enc: 'A128GCM' }).encrypt(key);",
    "jwtDecrypt(token, key, { keyManagementAlgorithms: ['A128GCMKW'], contentEncryptionAlgorithms: ['A128GCM'] });"
  ].join('\n'));
  const report = { schemaVersion: '1.1', operations: evaluate(result) };
  const bom = toCbom(report);
  assert.equal(bom.components.length, 4);
  assert.ok(bom.components.every(item => item.cryptoProperties.algorithmProperties.parameterSetIdentifier === '128'));
  assert.equal(bom.components.filter(item => item.properties.some(p => p.name === 'cryptobridge:purpose' && p.value === 'key-management')).length, 2);
  assert.match(toCbomXml(report), /key-management/);
});


test('JWE literal compound suites retain component identity and domain across consumers', () => {
  const source = "import { CompactEncrypt, jwtDecrypt } from 'jose';\n";
  const all = [];
  for (const [size, digest] of [['128', '256'], ['192', '384'], ['256', '512']]) {
    const alg = 'PBES2-HS' + digest + '+A' + size + 'KW';
    const enc = 'A' + size + 'CBC-HS' + digest;
    const result = analyze(source +
      "new CompactEncrypt(payload).setProtectedHeader(" + JSON.stringify({ alg, enc }) + ").encrypt(key);\n" +
      "jwtDecrypt(token, key, " + JSON.stringify({ keyManagementAlgorithms: [alg], contentEncryptionAlgorithms: [enc] }) + ");");
    const expected = [
      ['PBKDF2', 'key-management', undefined, alg], ['HMAC', 'key-management', undefined, alg],
      ['SHA-' + digest, 'key-management', undefined, alg], ['AES-KW', 'key-management', size, alg],
      ['AES-CBC', 'encryption', size, enc], ['HMAC', 'encryption', undefined, enc],
      ['SHA-' + digest, 'encryption', undefined, enc]
    ];
    assert.deepEqual(result.slice(0, 7).map(item => [item.algorithm, item.purpose, item.parameters?.parameterSetIdentifier, item.parameters?.jweSuite]), expected);
    assert.deepEqual(result.slice(7).map(item => [item.algorithm, item.purpose, item.parameters?.parameterSetIdentifier, item.parameters?.jweSuite]),
      expected.map(([name, purpose, bits, suite]) => [name, purpose === 'encryption' ? 'decryption' : purpose, bits, suite]));
    assert.ok(result.slice(7).every(item => item.algorithmRole === 'allowlist'));
    all.push(...result);
  }
  const report = { schemaVersion: '1.1', findings: [], operations: evaluate(all) };
  const bom = toCbom(report);
  assert.equal(bom.components.length, 42);
  assert.ok(bom.components.every(item => item.properties.some(p => p.name === 'cryptobridge:jwe-suite')));
  assert.match(toCbomXml(report), /PBES2-HS256\+A128KW/);
  const work = migrationWorklist(report).operations;
  assert.equal(work.length, 42);
  assert.ok(work.every(item => item.parameters?.jweSuite && item.approvalRequired));
  const before = { ...report, operations: [report.operations.find(item => item.algorithm === 'HMAC' && item.purpose === 'encryption')] };
  const after = { ...report, operations: [report.operations.find(item => item.algorithm === 'HMAC' && item.purpose === 'encryption' && item.parameters.jweSuite === 'A192CBC-HS384')] };
  const changes = compareReports(before, after).operationChanges;
  assert.equal(changes.length, 2);
  assert.deepEqual(new Set(changes.map(item => item.parameters.jweSuite)), new Set(['A128CBC-HS256', 'A192CBC-HS384']));
});

test('compound JWE projection rejects malformed suites, wrong domains and unverified suite metadata', () => {
  const source = "import { CompactEncrypt, jwtDecrypt } from 'jose';\n";
  for (const [alg, enc] of [
    ['PBES2-HS256+A256KW', 'A128CBC-HS512'],
    ['A128CBC-HS256', 'PBES2-HS256+A128KW'],
    ['pbes2-hs256+a128kw', 'a128cbc-hs256'],
    ['ECDH-ES', 'unknown']
  ]) {
    const result = analyze(source + "new CompactEncrypt(payload).setProtectedHeader(" + JSON.stringify({ alg, enc }) + ").encrypt(key);");
    assert.deepEqual(result.map(item => item.algorithm), [null, null]);
  }
  const dynamic = analyze(source + "const suite = 'A128CBC-HS256'; new CompactEncrypt(payload).setProtectedHeader({ alg: 'dir', enc: suite }).encrypt(key);");
  assert.deepEqual(dynamic.map(item => item.algorithm), [null, null]);
  const spread = analyze(source + "jwtDecrypt(...args);");
  assert.deepEqual(spread.map(item => item.algorithm), [null, null]);
  const operation = { ...analyze(source + "new CompactEncrypt(payload).setProtectedHeader({ alg: 'dir', enc: 'A128CBC-HS256' }).encrypt(key);")[1] };
  for (const modified of [
    { ...operation, parameters: { parameterSetIdentifier: '128', jweSuite: 'A256CBC-HS512' } },
    { ...operation, library: 'node:crypto' },
    { ...operation, purpose: 'hash' }
  ]) {
    const bom = toCbom({ schemaVersion: '1.1', operations: [modified] });
    assert.ok(!bom.components[0].properties.some(p => p.name === 'cryptobridge:jwe-suite'));
  }
});


test('CX-001 preserves distinct JOSE identifiers across all report consumers', () => {
  const make = alg => ({ schemaVersion: '1.1', findings: [], operations: evaluate(analyze(
    "import { CompactSign } from 'jose'; new CompactSign(data).setProtectedHeader({alg:'" + alg + "'}).sign(key);"
  )) });
  const before = make('RS256'), after = make('PS512');
  assert.equal(before.operations[0].algorithm, 'RSA');
  assert.equal(after.operations[0].algorithm, 'RSA');
  assert.equal(before.operations[0].parameters.joseAlgorithm, 'RS256');
  assert.equal(after.operations[0].parameters.joseAlgorithm, 'PS512');
  const oldBom = toCbom(before), newBom = toCbom(after);
  assert.notEqual(oldBom.components[0]['bom-ref'], newBom.components[0]['bom-ref']);
  assert.ok(newBom.components[0].properties.some(p => p.name === 'cryptobridge:jose-algorithm' && p.value === 'PS512'));
  assert.match(toCbomXml(after), /cryptobridge:jose-algorithm">PS512</);
  assert.notDeepEqual(migrationWorklist(before).operations, migrationWorklist(after).operations);
  assert.deepEqual(new Set(compareReports(before, after).operationChanges.map(x => x.parameters.joseAlgorithm)), new Set(['RS256', 'PS512']));
  const mixed = analyze(jwt + "jwt.sign(p,k,{algorithm:'RS256'}); jwt.verify(t,k,{algorithms:['RS256','PS512']});");
  assert.deepEqual(mixed.map(x => x.parameters.joseAlgorithm), ['RS256','RS256','PS512']);
  assert.deepEqual(mixed.map(x => x.algorithmRole), [undefined,'allowlist','allowlist']);
  assert.equal(toCbom({schemaVersion:'1.1',operations:mixed}).components.length, 3);
  for (const [a,b] of [['HS256','HS512'],['RS256','RS512'],['PS256','PS512']]) {
    assert.equal(compareReports(make(a),make(b)).operationChanges.length, 2);
  }
  for (const op of [
    {...before.operations[0], parameters:{joseAlgorithm:'HS256'}},
    {...before.operations[0], library:'node:crypto'},
    {...before.operations[0], purpose:'hash'},
    {...before.operations[0], parameters:{joseAlgorithm:'rs256'}}
  ]) {
    assert.ok(!toCbom({schemaVersion:'1.1',operations:[op]}).components[0].properties.some(p=>p.name==='cryptobridge:jose-algorithm'));
  }
});

test('CX-001 distinguishes simple JWE algorithm identifiers and preserves domain separation', () => {
  const make = alg => ({schemaVersion:'1.1',findings:[],operations:analyze(
    "import { CompactEncrypt } from 'jose'; new CompactEncrypt(p).setProtectedHeader({alg:'"+alg+"',enc:'A128GCM'}).encrypt(k);"
  )});
  const before=make('RSA-OAEP'), after=make('RSA-OAEP-256');
  assert.equal(before.operations[0].algorithm,'RSA');
  assert.equal(after.operations[0].parameters.joseAlgorithm,'RSA-OAEP-256');
  assert.equal(after.operations[1].parameters.joseAlgorithm,'A128GCM');
  assert.equal(compareReports(before,after).operationChanges.length,2);
  assert.notDeepEqual(toCbom(before),toCbom(after));
  assert.deepEqual(make('RS256').operations.map(x=>x.algorithm),[null,'AES-GCM']);
});


test('JWE closed single-use protected headers retain literal algorithm domains', () => {
  const source = "import { CompactEncrypt, EncryptJWT, FlattenedEncrypt } from 'jose';\n";
  for (const builder of ['CompactEncrypt', 'EncryptJWT', 'FlattenedEncrypt']) {
    for (const body of [
      "const header = { alg: 'A128KW', enc: 'A256GCM' }; new " + builder + "(payload).setProtectedHeader(header).encrypt(key);",
      "const header = { alg: 'A128KW', enc: 'A256GCM' }; const item = new " + builder + "(payload).setProtectedHeader(header); item.encrypt(key);",
      "new " + builder + "(payload).setProtectedHeader(({ alg: 'A128KW', enc: 'A256GCM' })).encrypt(key);"
    ]) {
      const result = analyze(source + body);
      assert.deepEqual(result.map(item => [item.algorithm, item.purpose]), [
        ['AES-KW', 'key-management'], ['AES-GCM', 'encryption']
      ], body);
    }
  }
  for (const body of [
    "let header = { alg: 'A128KW', enc: 'A256GCM' }; new CompactEncrypt(payload).setProtectedHeader(header).encrypt(key);",
    "const header = { alg: 'A128KW', enc: 'A256GCM' }; use(header); new CompactEncrypt(payload).setProtectedHeader(header).encrypt(key);",
    "const header = { alg: 'A128KW', enc: 'A256GCM' }; header.alg = 'RSA-OAEP'; new CompactEncrypt(payload).setProtectedHeader(header).encrypt(key);",
    "const header = { alg: 'A128KW', enc: 'A256GCM', ...extra }; new CompactEncrypt(payload).setProtectedHeader(header).encrypt(key);",
    "const header = { alg: 'A128KW', enc: dynamic }; new CompactEncrypt(payload).setProtectedHeader(header).encrypt(key);",
    "const header = { alg: 'A128KW', alg: 'RSA-OAEP', enc: 'A256GCM' }; new CompactEncrypt(payload).setProtectedHeader(header).encrypt(key);",
    "export const header = { alg: 'A128KW', enc: 'A256GCM' }; new CompactEncrypt(payload).setProtectedHeader(header).encrypt(key);",
    "const header = { alg: 'A128KW', enc: 'A256GCM' }; function run() { return new CompactEncrypt(payload).setProtectedHeader(header).encrypt(key); }"
  ]) {
    assert.deepEqual(analyze(source + body).map(item => item.algorithm), [null, null], body);
  }
});


test('JWS closed literal protected headers retain algorithm identity', () => {
  const source = "import { SignJWT, CompactSign, FlattenedSign } from 'jose';\n";
  for (const builder of ['SignJWT', 'CompactSign', 'FlattenedSign']) {
    for (const body of [
      "const header = { alg: 'PS512' }; new " + builder + "(payload).setProtectedHeader(header).sign(key);",
      "const header = { alg: 'PS512' }; const item = new " + builder + "(payload).setProtectedHeader(header); item.sign(key);",
      "new " + builder + "(payload).setProtectedHeader(({ alg: 'PS512' })).sign(key);"
    ]) {
      const result = analyze(source + body);
      assert.equal(result.length, 1, body);
      assert.equal(result[0].algorithm, 'RSA', body);
      assert.equal(result[0].parameters?.joseAlgorithm, 'PS512', body);
      assert.equal(result[0].purpose, 'signature', body);
    }
  }
  for (const body of [
    "let header = { alg: 'RS256' }; const item = new SignJWT(p).setProtectedHeader(header); item.sign(k);",
    "const header = { alg: 'RS256' }; const item = new SignJWT(p).setProtectedHeader(header); header.alg = 'HS256'; item.sign(k);",
    "const header = { alg: 'RS256' }; escape(header); const item = new SignJWT(p).setProtectedHeader(header); item.sign(k);",
    "export const header = { alg: 'RS256' }; const item = new SignJWT(p).setProtectedHeader(header); item.sign(k);",
    "const header = { alg: 'RS256', ...extra }; const item = new SignJWT(p).setProtectedHeader(header); item.sign(k);",
    "const header = { alg: 'RS256', alg: 'HS256' }; const item = new SignJWT(p).setProtectedHeader(header); item.sign(k);",
    "const header = { alg: dynamic }; const item = new SignJWT(p).setProtectedHeader(header); item.sign(k);",
    "const header = { alg: 'RS256' }; function f() { const item = new SignJWT(p).setProtectedHeader(header); return item.sign(k); }"
  ]) {
    assert.deepEqual(analyze(source + body).map(item => item.algorithm), [null], body);
  }
});

test('JOSE erased TypeScript wrappers preserve closed literal header evidence', () => {
  const source = "import { SignJWT, CompactEncrypt } from 'jose';\n";
  const result = analyzeSource('auth.mts', source + [
    "const h = ({ alg: 'ES384' } as const); const b = new SignJWT(p).setProtectedHeader(h); b.sign(k);",
    "const e = ({ alg: 'A128KW', enc: 'A256GCM' } satisfies { alg: string; enc: string }); const c = new CompactEncrypt(p).setProtectedHeader(e); c.encrypt(k);",
    "const unknown = (dynamic as { alg: 'RS256' }); const d = new SignJWT(p).setProtectedHeader(unknown); d.sign(k);"
  ].join('\n'));
  assert.equal(result.status, 'parsed');
  assert.deepEqual(result.operations.map(item => item.algorithm), ['P-384', 'AES-KW', 'AES-GCM', null]);
});


test('JOSE builder receiver normalization preserves only bounded underlying evidence', () => {
  const source = "import { SignJWT, CompactEncrypt } from 'jose';\n";
  const signing = "new SignJWT(p).setProtectedHeader({ alg: 'PS512' })";
  const encrypting = "new CompactEncrypt(p).setProtectedHeader({ alg: 'A128KW', enc: 'A256GCM' })";
  for (const body of [
    "(" + signing + " as SignJWT).sign(k);",
    "(<SignJWT>" + signing + ").sign(k);",
    "(" + signing + "!).sign(k);",
    "(" + signing + " satisfies SignJWT).sign(k);",
    "const b = " + signing + "; (b as SignJWT).sign(k);",
    "const b = (" + signing + " as SignJWT); b.sign(k);"
  ]) {
    const result = analyzeSource('auth.mts', source + body);
    assert.equal(result.status, 'parsed', body);
    assert.deepEqual(result.operations.map(item => [item.algorithm, item.parameters?.joseAlgorithm]), [['RSA', 'PS512']], body);
  }
  for (const body of [
    "(" + encrypting + " as CompactEncrypt).encrypt(k);",
    "const b = " + encrypting + "; (b!).encrypt(k);"
  ]) {
    const result = analyzeSource('auth.mts', source + body);
    assert.equal(result.status, 'parsed', body);
    assert.deepEqual(result.operations.map(item => [item.algorithm, item.purpose]), [
      ['AES-KW', 'key-management'], ['AES-GCM', 'encryption']
    ], body);
  }
  for (const body of [
    "(dynamic as SignJWT).sign(k);",
    "const b = dynamic as SignJWT; b.sign(k);",
    "const b = " + signing + "; escape(b); (b as SignJWT).sign(k);",
    "const b = " + signing + "; function f() { return (b as SignJWT).sign(k); }",
    "(" + signing + " as SignJWT)?.sign(k);",
    "(".repeat(9) + signing + ")".repeat(9) + ".sign(k);"
  ]) {
    const result = analyzeSource('auth.mts', source + body);
    assert.equal(result.status, 'parsed', body);
    assert.deepEqual(result.operations, [], body);
  }
});

test('pilot JWS direct calls preserve JOSE identifiers and dynamic algorithm uncertainty', () => {
  const source = `
    const jws = require('jws');
    jws.sign({header: {alg: 'RS256'}, payload, secret: key});
    jws.createSign({header: {alg: 'PS512'}, payload, privateKey: key});
    jws.verify(token, 'HS256', key);
    jws.sign({header, payload, secret: key});
    jws.verify(token, decoded.header.alg, key);
    jws.sign({header: {alg: 'HS256', ...overrides}, payload});
    jws.sign({header: {alg: 'HS256'}, ...overrides});
    jws.sign({header: {alg: 'none'}, payload});
  `;
  const result = analyzeSource('fixture.js', source);
  assert.deepEqual(result.operations.map(o => [o.method, o.algorithm, o.parameters?.joseAlgorithm]), [
    ['sign', 'RSA', 'RS256'], ['createSign', 'RSA', 'PS512'], ['verify', 'HMAC', 'HS256'],
    ['sign', null, undefined], ['verify', null, undefined], ['sign', null, undefined],
    ['sign', null, undefined], ['sign', 'none', 'none']
  ]);
  assert.equal(result.escapedCryptoBinding, undefined);
});

test('JWS ESM, destructuring, and escaped or shadowed handles', () => {
  for (const source of [
    "import {sign as signJws} from 'jws'; signJws({header:{alg:'ES256'}});",
    "const {sign} = require('jws'); sign({header:{alg:'ES256'}});",
    "import * as jws from 'jws'; jws.sign({header:{alg:'ES256'}});",
    "var jws = require('jws'); jws.sign({header:{alg:'ES256'}});"
  ]) {
    assert.equal(analyzeSource('fixture.js', source).operations[0]?.algorithm, 'P-256', source);
  }
  for (const source of [
    "const jws = require('jws'); jws.sign = fake; jws.sign({header:{alg:'ES256'}});",
    "const jws = require('jws'); consume(jws); jws.sign({header:{alg:'ES256'}});",
    "var jws = require('jws'); jws = fake; jws.sign({header:{alg:'ES256'}});"
  ]) {
    const result = analyzeSource('fixture.js', source);
    assert.deepEqual(result.operations, [], source);
    assert.equal(result.escapedCryptoBinding, true, source);
  }
  assert.deepEqual(analyzeSource('fixture.js', "function f(jws) { jws.sign({header:{alg:'ES256'}}); }").operations, []);
});

test('JWS decode is not verification and an unmodified var binding does not escape', () => {
  const report = analyzeSource('decode.js', "var jws = require('jws'); module.exports = function (token) { return jws.decode(token); };");
  assert.deepEqual(report.operations, []);
  assert.equal(report.escapedCryptoBinding, undefined);
});
