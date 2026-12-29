import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource, createSourceResolver } from '../packages/scanner/semantic.js';

function analyze(source) {
  const lookup = createSourceResolver(new Map([['main.mjs', source]]));
  const result = analyzeSource('main.mjs', source, lookup);
  assert.equal(result.status, 'parsed', source);
  return result;
}

const operations = source => analyze(source).operations;
const summary = item => [item.method, item.purpose, item.algorithm];
const head = "import * as j from 'jose';\n";

function forms(name) {
  return [
    ["import {" + name + " as r} from 'jose';", 'r'],
    ["import * as c from 'jose';", 'c.' + name],
    ["import c from 'jose';", "c['" + name + "']"],
    ["const c = require('jose');", 'c.' + name],
    ["const {" + name + ": r} = require('jose');", 'r']
  ];
}

function read(source, expected) {
  const result = analyze(source);
  assert.deepEqual(result.operations.map(summary), expected, source);
  assert.equal(result.unsupportedLibraries, undefined, source);
  assert.equal(result.nativeCalls, undefined, source);
}

function unrelated(name) {
  for (const source of [
    'function ' + name + '() {} ' + name + '(x);',
    'function f(' + name + ') { ' + name + '(x); }',
    'const c = {}; c.' + name + '(x);',
    "import {" + name + "} from './local.js'; " + name + '(x);'
  ]) assert.deepEqual(analyze(source).operations, [], source);
}

const calls = [
  ['exportJWK', 'key-export', 'key', null],
  ['exportPKCS8', 'key-export', 'key', null],
  ['exportSPKI', 'key-export', 'key', null],
  ['calculateJwkThumbprint', 'hash', "key, 'sha256'", 'SHA-256'],
  ['calculateJwkThumbprintUri', 'hash', "key, 'sha512'", 'SHA-512'],
  ['createLocalJWKSet', 'key-import', 'keys', null],
  ['createRemoteJWKSet', 'key-import', 'url', null],
  ['EmbeddedJWK', 'key-import', 'header, token', null]
];

test('jose export, thumbprint and key set calls are read in every import form', () => {
  for (const [name, purpose, args, algorithm] of calls) {
    for (const [declaration, call] of forms(name)) {
      read(declaration + '\n' + call + '(' + args + ');', [[name, purpose, algorithm]]);
      assert.equal(operations(declaration + '\n' + call + '(' + args + ');')[0].line, 2);
    }
    read(head + 'j.' + name + '(unknown, unknown);', [[name, purpose, null]]);
    read(head + 'j.' + name + '(...args);', [[name, purpose, null]]);
    unrelated(name);
    const passed = analyze(head + 'use(j.' + name + ');');
    assert.deepEqual(passed.operations, [], name);
    assert.deepEqual(passed.unsupportedLibraries, ['jose'], name);
  }
  read(head + 'j.calculateJwkThumbprint(key);', [['calculateJwkThumbprint', 'hash', null]]);
  read(head + "j.calculateJwkThumbprint(key, 'sha1');", [['calculateJwkThumbprint', 'hash', null]]);
  read(head + "j.calculateJwkThumbprint(key, 'sha384');", [['calculateJwkThumbprint', 'hash', 'SHA-384']]);
});

test('UnsecuredJWT encode and decode report the fixed none algorithm', () => {
  for (const [declaration, call] of forms('UnsecuredJWT')) {
    read(declaration + '\nnew ' + call + '(claims).setIssuer(i).encode();', [['UnsecuredJWT.encode', 'signature', 'none']]);
    read(declaration + '\n' + call + '.decode(token);', [['UnsecuredJWT.decode', 'verification', 'none']]);
  }
  read(head + 'const u = new j.UnsecuredJWT(c);\nu.setIssuer(i);\nu.encode();', [['UnsecuredJWT.encode', 'signature', 'none']]);
  read(head + 'j.UnsecuredJWT.decode(...args);', [['UnsecuredJWT.decode', 'verification', null]]);
  for (const source of [
    'class UnsecuredJWT {}\nnew UnsecuredJWT().encode();\nUnsecuredJWT.decode(t);',
    "import {UnsecuredJWT} from './local.js';\nnew UnsecuredJWT().encode();\nUnsecuredJWT.decode(t);",
    'const c = {}; c.UnsecuredJWT.decode(t);'
  ]) assert.deepEqual(operations(source), [], source);
  for (const source of [head + 'use(j.UnsecuredJWT.decode);', head + 'new j.UnsecuredJWT(c);']) {
    assert.deepEqual(analyze(source).unsupportedLibraries, ['jose'], source);
  }
});

test('GeneralSign emits one signature per addSignature with its protected alg', () => {
  const chain = ".addSignature(a).setProtectedHeader({alg: 'ES256'})" +
    ".addSignature(b, options).setProtectedHeader({alg: 'ML-DSA-65'}).setUnprotectedHeader(h)" +
    ".addSignature(c).setUnprotectedHeader({alg: 'RS256'}).sign();";
  for (const [declaration, call] of forms('GeneralSign')) {
    read(declaration + '\nawait new ' + call + '(payload)' + chain,
      ['P-256', 'ML-DSA', null].map(algorithm => ['GeneralSign.sign', 'signature', algorithm]));
  }
  const found = operations(head + 'await new j.GeneralSign(p)' + chain);
  assert.equal(found[1].parameters.parameterSetIdentifier, '65');
  assert.equal(found[1].parameters.joseAlgorithm, 'ML-DSA-65');
  assert.ok(found.every(item => item.line === 2));
  read(head + "const g = new j.GeneralSign(p).addSignature(k).setProtectedHeader({alg: 'PS256'}).done();\ng.sign();",
    [['GeneralSign.sign', 'signature', 'RSA']]);
  read(head + 'new j.GeneralSign(p).addSignature(k).setProtectedHeader(header).sign();', [['GeneralSign.sign', 'signature', null]]);
  read(head + 'new j.GeneralSign(p).addSignature(k).sign();', [['GeneralSign.sign', 'signature', null]]);
  for (const source of [
    "const g = new j.GeneralSign(p);\ng.addSignature(k).setProtectedHeader({alg: 'ES256'});\ng.sign();",
    "new j.GeneralSign(p).addSignature(k).setProtectedHeader({alg: 'ES256'}).other().sign();",
    "new j.GeneralSign(p).addSignature(...args).setProtectedHeader({alg: 'ES256'}).sign();",
    "new j.GeneralSign(...args).addSignature(k).setProtectedHeader({alg: 'ES256'}).sign();",
    "new j.GeneralSign(p)" + ".addSignature(k).setProtectedHeader({alg: 'ES256'})".repeat(40) + '.sign();'
  ]) read(head + source, [['GeneralSign.sign', 'signature', null]]);
  for (const source of [
    'class GeneralSign {}\nnew GeneralSign().sign();',
    "import {GeneralSign} from './local.js';\nnew GeneralSign().addSignature(k).sign();",
    'const c = {}; new c.GeneralSign().sign();'
  ]) assert.deepEqual(operations(source), [], source);
  assert.deepEqual(analyze(head + 'use(j.GeneralSign);').unsupportedLibraries, ['jose']);
});

const encrypted = item => [item.purpose, item.algorithm, item.parameters?.parameterSetIdentifier];

test('GeneralEncrypt emits one key management entry per recipient and one content entry', () => {
  const chain = ".setProtectedHeader({enc: 'A256GCM'}).addRecipient(a).setUnprotectedHeader({alg: 'RSA-OAEP-256'})" +
    ".addRecipient(b).setUnprotectedHeader({alg: 'A128KW'}).addRecipient(c).encrypt();";
  const expected = [['key-management', 'RSA', undefined], ['key-management', 'AES-KW', '128'],
    ['key-management', null, undefined], ['encryption', 'AES-GCM', '256']];
  for (const [declaration, call] of forms('GeneralEncrypt')) {
    const source = declaration + '\nawait new ' + call + '(plaintext)' + chain;
    assert.deepEqual(operations(source).map(encrypted), expected, source);
    assert.equal(analyze(source).unsupportedLibraries, undefined, source);
  }
  const shared = head + "new j.GeneralEncrypt(p).setProtectedHeader({alg: 'A256KW', enc: 'A128CBC-HS256'})" +
    '.addRecipient(a).addRecipient(b).done().encrypt();';
  assert.deepEqual(operations(shared).map(item => [item.purpose, item.algorithm]),
    [['key-management', 'AES-KW'], ['key-management', 'AES-KW'],
      ['encryption', 'AES-CBC'], ['encryption', 'HMAC'], ['encryption', 'SHA-256']]);
  const sharedUnprotected = head + "new j.GeneralEncrypt(p).setProtectedHeader({enc: 'A128GCM'})" +
    ".setSharedUnprotectedHeader({alg: 'A128KW'}).addRecipient(a).encrypt();";
  assert.deepEqual(operations(sharedUnprotected).map(item => item.algorithm), ['AES-KW', 'AES-GCM']);
  for (const source of [
    "const g = new j.GeneralEncrypt(p).setProtectedHeader({enc: 'A128GCM'});\ng.addRecipient(k);\ng.encrypt();",
    "new j.GeneralEncrypt(p).setProtectedHeader({alg: 'A128KW', enc: 'A128GCM'}).addRecipient(k).other().encrypt();",
    "new j.GeneralEncrypt(p).setProtectedHeader(header).addRecipient(k).encrypt(...args);"
  ]) {
    assert.deepEqual(operations(head + source).map(item => [item.purpose, item.algorithm]),
      [['key-management', null], ['encryption', null]], source);
  }
  for (const source of [
    'class GeneralEncrypt {}\nnew GeneralEncrypt().encrypt();',
    "import {GeneralEncrypt} from './local.js';\nnew GeneralEncrypt().addRecipient(k).encrypt();"
  ]) assert.deepEqual(operations(source), [], source);
});

test('importJWK resolves the algorithm from argument, JWK alg, then key type and curve', () => {
  const imported = args => operations(head + 'j.importJWK(' + args + ');').map(item => [item.purpose, item.algorithm]);
  for (const [args, algorithm] of [
    ["{kty: 'EC', crv: 'P-384'}, 'ES256'", 'P-256'],
    ["{kty: 'EC', crv: 'P-384', alg: 'RS256'}", 'RSA'],
    ["{kty: 'EC', crv: 'P-384', x: 'x', y: 'y'}", 'P-384'],
    ["{kty: 'EC', crv: 'secp256k1', x: 'x', y: 'y'}", 'secp256k1'],
    ["{kty: 'OKP', crv: 'X25519', x: 'x'}", 'X25519'],
    ["{kty: 'RSA', n: 'n', e: 'e'}", 'RSA'],
    ["{kty: 'AKP', alg: 'ML-DSA-87', pub: 'p'}", 'ML-DSA'],
    ["{kty: 'oct', k: 'k'}", null],
    ["{kty: 'oct', k: 'k', alg: 'HS256'}", 'HMAC'],
    ["{kty: 'EC', crv: 'P-384', x: 'x', y: 'y', alg: chosen}", null],
    ["{kty: 'EC', crv: 'P-384', x: 'x', y: 'y'}, chosen", null],
    ['unknown', null], ['...args', null]
  ]) assert.deepEqual(imported(args), [['key-import', algorithm]], args);
});

test('ML-DSA identifiers are read for jose only', () => {
  const found = operations(head + "j.generateKeyPair('ML-DSA-44');\nj.jwtVerify(t, k, {algorithms: ['ML-DSA-87']});");
  assert.deepEqual(found.map(item => [item.algorithm, item.parameters.parameterSetIdentifier]), [['ML-DSA', '44'], ['ML-DSA', '87']]);
  assert.equal(operations("import jwt from 'jsonwebtoken';\njwt.sign(p, k, {algorithm: 'ML-DSA-44'});")[0].algorithm, null);
});
