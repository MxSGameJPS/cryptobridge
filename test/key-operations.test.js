import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource, createSourceResolver } from '../packages/scanner/semantic.js';

function analyze(source, files = {}) {
  const lookup = createSourceResolver(new Map(Object.entries({ ...files, 'main.mjs': source })));
  const result = analyzeSource('main.mjs', source, lookup);
  assert.equal(result.status, 'parsed', source);
  return result;
}

const operations = source => analyze(source).operations;
const summary = item => [item.method, item.purpose, item.algorithm, item.parameters?.parameterSetIdentifier];

// EN: Every import form of one function; `call` is what the source writes in front of the arguments.
function importForms(library, method) {
  const [head, ...rest] = method.split('.');
  const tail = rest.map(name => '.' + name).join('');
  return [
    ["import {" + head + " as r} from '" + library + "';", 'r' + tail],
    ["import * as c from '" + library + "';", 'c.' + method],
    ["import c from '" + library + "';", "c['" + head + "']" + tail],
    ["const c = require('" + library + "');", 'c.' + method],
    ["const {" + head + ": r} = require('" + library + "');", 'r' + tail]
  ];
}

function single(source, method, purpose, algorithm, parameter, line = 2) {
  const found = operations(source);
  assert.equal(found.length, 1, source);
  assert.deepEqual(summary(found[0]), [method, purpose, algorithm, parameter], source);
  assert.equal(found[0].line, line, source);
  assert.equal(analyze(source).nativeCalls, undefined, source);
}

function untouched(method) {
  const name = method.split('.').at(-1);
  for (const source of [
    'function ' + name + '() {} ' + name + "('aes');",
    'function f(' + name + ') { ' + name + "('aes'); }",
    'const c = {}; c.' + method + "('aes');",
    "function f(crypto) { crypto." + method + "('aes'); }",
    "import {" + method.split('.')[0] + " as r} from './local.js'; r('aes');"
  ]) assert.deepEqual(analyze(source).operations, [], source);
}

const native = [
  ['generateKey', 'key-generation', "'aes', {length: 256}, done", 'AES', '256'],
  ['generateKeySync', 'key-generation', "'aes', {length: 128}", 'AES', '128'],
  ['generateKey', 'key-generation', "'hmac', {length: 256}, done", 'HMAC', undefined],
  ['argon2', 'key-derivation', "'argon2id', options, done", 'Argon2id', undefined],
  ['argon2Sync', 'key-derivation', "'argon2d', options", 'Argon2d', undefined],
  ['argon2Sync', 'key-derivation', "'argon2i', options", 'Argon2i', undefined],
  ['KeyObject.from', 'key-import', 'key', null, undefined],
  ['createDiffieHellman', 'key-agreement', '2048', null, undefined],
  ['createDiffieHellmanGroup', 'key-agreement', "'modp14'", 'DH', undefined],
  ['getDiffieHellman', 'key-agreement', "'modp14'", 'DH', undefined]
];

test('node:crypto key functions report purpose, proven family and location in every import form', () => {
  for (const [method, purpose, args, algorithm, parameter] of native) {
    for (const [declaration, call] of importForms('node:crypto', method)) {
      single(declaration + '\n' + call + '(' + args + ');', method, purpose, algorithm, parameter);
    }
    untouched(method);
  }
});

test('unknown or spread node:crypto arguments never assert a family', () => {
  for (const [method, purpose] of native) {
    const fixed = ['createDiffieHellmanGroup', 'getDiffieHellman'].includes(method);
    for (const args of ['unknown, {length: 256}', '...args']) {
      if (fixed && args !== '...args') continue;
      single("import * as c from 'node:crypto';\nc." + method + '(' + args + ');', method, purpose, null, undefined);
    }
  }
  for (const args of ["'aes', {length}", "'aes', {length: 100}", "'aes', options", "'aes', {length: 256, ...rest}"]) {
    single("import * as c from 'node:crypto';\nc.generateKeySync(" + args + ');', 'generateKeySync', 'key-generation', 'AES', undefined);
  }
  single("import * as c from 'node:crypto';\nc.generateKeySync('AES-256', {length: 256});", 'generateKeySync', 'key-generation', null, undefined);
  single("import * as c from 'node:crypto';\nc.argon2Sync('argon2', o);", 'argon2Sync', 'key-derivation', null, undefined);
});

test('ECDH.convertKey, parsePKCS12 and createMac stay warnings only', () => {
  for (const method of ['ECDH.convertKey', 'parsePKCS12', 'createMac']) {
    const result = analyze("import * as c from 'node:crypto';\nc." + method + '(unknown);');
    assert.deepEqual(result.operations, [], method);
    assert.equal(result.nativeCalls[0].method, method);
  }
});

const head = "import * as c from 'node:crypto';\n";
const x25519 = "const a = c.generateKeyPairSync('x25519');\nconst b = c.generateKeyPairSync('x25519');\n";

test('diffieHellman claims X25519 only from proven key pairs or imports', () => {
  const agreed = source => operations(source).filter(item => item.method === 'diffieHellman').map(item => item.algorithm);
  assert.deepEqual(agreed(head + x25519 + 'c.diffieHellman({privateKey: a.privateKey, publicKey: b.publicKey});'), ['X25519']);
  assert.deepEqual(agreed(head + "const a = c.generateKeyPairSync('x25519');\nc.diffieHellman({privateKey: a.privateKey, publicKey: peer}, done);"), ['X25519']);
  assert.deepEqual(agreed(head + "const {publicKey, privateKey} = c.generateKeyPairSync('x25519');\nc.diffieHellman({privateKey, publicKey});"), ['X25519']);
  const imported = "const key = c.createPrivateKey({key: {kty: 'OKP', crv: 'X25519', d: 'x', x: 'y'}, format: 'jwk'});\n";
  assert.deepEqual(agreed(head + imported + 'c.diffieHellman({privateKey: key, publicKey: peer});'), ['X25519']);
  for (const source of [
    'c.diffieHellman(options);', 'c.diffieHellman({privateKey: mine, publicKey: theirs});', 'c.diffieHellman(...args);',
    "const a = c.generateKeyPairSync('x25519');\nc.diffieHellman({privateKey: a.privateKey, publicKey: theirs}, ...args);",
    "const a = c.generateKeyPairSync('x25519');\nc.diffieHellman({privateKey: a.privateKey, ...rest});",
    "const a = c.generateKeyPairSync('x25519');\nconst b = c.generateKeyPairSync('ed25519');\nc.diffieHellman({privateKey: a.privateKey, publicKey: b.publicKey});",
    "const a = c.generateKeyPairSync('ec', {namedCurve: 'P-256'});\nc.diffieHellman({privateKey: a.privateKey, publicKey: theirs});"
  ]) assert.deepEqual(agreed(head + source), [null], source);
  untouched('diffieHellman');
});

const rsaPair = "const pair = c.generateKeyPairSync('rsa', {modulusLength: 2048});\n";
const rsaUses = [
  ['publicEncrypt', 'encryption', 'publicKey'], ['privateDecrypt', 'decryption', 'privateKey'],
  ['privateEncrypt', 'private-key-operation', 'privateKey'], ['publicDecrypt', 'public-key-operation', 'publicKey']
];

test('public key operations claim RSA only from a proven RSA key', () => {
  const used = (source, method) => operations(source).filter(item => item.method === method);
  for (const [method, purpose, role] of rsaUses) {
    for (const source of [
      head + rsaPair + 'c.' + method + '(pair.' + role + ', data);',
      head + rsaPair + 'c.' + method + '({key: pair.' + role + '}, data);',
      head + "const {publicKey, privateKey} = c.generateKeyPairSync('rsa', {modulusLength: 2048});\nc." + method + '(' + role + ', data);',
      head + "const key = c.createPrivateKey({key: {kty: 'RSA', n: 'n', e: 'e', d: 'd'}, format: 'jwk'});\nc." + method + '(key, data);'
    ]) {
      if (source.includes('createPrivateKey') && role !== 'privateKey') continue;
      assert.deepEqual(used(source, method).map(item => [item.purpose, item.algorithm]), [[purpose, 'RSA']], source);
    }
    for (const source of [
      head + 'c.' + method + '(unknown, data);',
      head + 'c.' + method + '({key: unknown}, data);',
      head + rsaPair + 'c.' + method + '(...args);',
      head + "const pair = c.generateKeyPairSync('x25519');\nc." + method + '(pair.' + role + ', data);'
    ]) assert.deepEqual(used(source, method).map(item => [item.purpose, item.algorithm]), [[purpose, null]], source);
    for (const [declaration, call] of importForms('node:crypto', method)) {
      single(declaration + '\n' + call + '(unknown, data);', method, purpose, null, undefined);
    }
    untouched(method);
  }
});

test('new generated key types do not change signature or encapsulation evidence', () => {
  for (const type of ['rsa', 'x25519']) {
    const pair = "const pair = c.generateKeyPairSync('" + type + "');\n";
    for (const call of ['c.sign(null, data, pair.privateKey);', 'c.verify(null, data, pair.publicKey, sig);',
      'c.encapsulate(pair.publicKey);', 'c.decapsulate(pair.privateKey, data);', 'c.createPublicKey(pair.privateKey);']) {
      const found = operations(head + pair + call).filter(item => item.line === 3);
      assert.deepEqual(found.map(item => item.algorithm), [null], type + ' ' + call);
    }
  }
});

const jwk = (kty, alg, rest) => "{kty: '" + kty + "', " + (alg ? "alg: '" + alg + "', " : '') + rest + '}';

test('literal AKP and secp256k1 JWK imports are read by the node rules', () => {
  const imported = (method, key) => operations(head + 'c.' + method + "({key: " + key + ", format: 'jwk'});")
    .map(summary);
  for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024']) {
    const family = alg.slice(0, 6), size = alg.split('-')[2];
    assert.deepEqual(imported('createPublicKey', jwk('AKP', alg, "pub: 'p'")), [['createPublicKey', 'key-import', family, size]], alg);
    assert.deepEqual(imported('createPrivateKey', jwk('AKP', alg, "pub: 'p', priv: 's'")), [['createPrivateKey', 'key-import', family, size]], alg);
    assert.equal(imported('createPrivateKey', jwk('AKP', alg, "pub: 'p', d: 's'"))[0][2], null, alg);
    assert.equal(imported('createPublicKey', jwk('AKP', alg, "priv: 's'"))[0][2], null, alg);
  }
  assert.equal(imported('createPublicKey', jwk('AKP', 'ML-DSA-99', "pub: 'p'"))[0][2], null);
  assert.equal(imported('createPublicKey', jwk('AKP', undefined, "pub: 'p'"))[0][2], null);
  assert.equal(imported('createPublicKey', jwk('EC', undefined, "crv: 'secp256k1', x: 'x', y: 'y'"))[0][2], 'secp256k1');
  assert.equal(imported('createPrivateKey', jwk('EC', undefined, "crv: 'secp256k1', x: 'x', y: 'y', d: 'd'"))[0][2], 'secp256k1');
  assert.equal(imported('createPrivateKey', jwk('EC', undefined, "crv: 'secp256k1', x: 'x', y: 'y'"))[0][2], null);
});

const webForms = [
  'export {};\ncrypto.subtle.', 'export {};\nglobalThis.crypto.subtle.',
  "import {webcrypto as w} from 'node:crypto';\nw.subtle.",
  "import * as c from 'node:crypto';\nc.webcrypto.subtle.",
  "import c from 'node:crypto';\nc.webcrypto.subtle.",
  "const {webcrypto: w} = require('node:crypto');\nw.subtle.",
  "const c = require('node:crypto');\nc.webcrypto.subtle."
];

test('Web Crypto encapsulation and export functions are operations in every access form', () => {
  const cases = [
    ['encapsulateBits', 'encapsulation', "'ML-KEM-768', key", 'ML-KEM', '768'],
    ['encapsulateKey', 'encapsulation', "{name: 'ML-KEM-1024'}, key, a, true, u", 'ML-KEM', '1024'],
    ['decapsulateBits', 'decapsulation', "{name: 'ML-KEM-512'}, key, data", 'ML-KEM', '512'],
    ['decapsulateKey', 'decapsulation', "'ML-KEM-768', key, data, a, true, u", 'ML-KEM', '768'],
    ['exportKey', 'key-export', "'jwk', key", null, undefined],
    ['getPublicKey', 'key-export', 'key, usages', null, undefined]
  ];
  for (const [method, purpose, args, algorithm, parameter] of cases) {
    for (const prefix of webForms) single(prefix + method + '(' + args + ');', method, purpose, algorithm, parameter);
    single('export {};\ncrypto.subtle.' + method + '(unknown, key);', method, purpose, null, undefined);
    single('export {};\ncrypto.subtle.' + method + '(...args);', method, purpose, null, undefined);
    if (purpose !== 'key-export') {
      single('export {};\ncrypto.subtle.' + method + "('RSA-OAEP', key);", method, purpose, null, undefined);
    }
    for (const source of [
      'function ' + method + '() {} ' + method + "('ML-KEM-768');",
      'const c = {}; c.' + method + "('ML-KEM-768');",
      'function f(crypto) { crypto.subtle.' + method + "('ML-KEM-768'); }"
    ]) assert.deepEqual(analyze(source).operations, [], source);
  }
});

test('Web Crypto JWK import falls back to the literal JWK only when the algorithm is unproven', () => {
  const imported = (key, algorithm, format = "'jwk'") => operations('export {};\ncrypto.subtle.importKey(' +
    format + ', ' + key + ', ' + algorithm + ', true, usages);').map(item => [item.purpose, item.algorithm, item.parameters?.parameterSetIdentifier]);
  const akp = jwk('AKP', 'ML-DSA-65', "pub: 'p'");
  assert.deepEqual(imported(akp, 'algorithm'), [['key-import', 'ML-DSA', '65']]);
  assert.deepEqual(imported(jwk('EC', undefined, "crv: 'secp256k1', x: 'x', y: 'y'"), 'algorithm'), [['key-import', 'secp256k1', undefined]]);
  assert.deepEqual(imported(jwk('OKP', undefined, "crv: 'Ed25519', x: 'x'"), 'algorithm'), [['key-import', 'Ed25519', undefined]]);
  assert.deepEqual(imported(jwk('RSA', undefined, "n: 'n', e: 'e'"), '{name: chosen}'), [['key-import', 'RSA', undefined]]);
  assert.deepEqual(imported(akp, "'AES-GCM'"), [['key-import', 'AES-GCM', undefined]]);
  assert.deepEqual(imported(akp, 'algorithm', "'raw'"), [['key-import', null, undefined]]);
  assert.deepEqual(imported(akp, 'algorithm', 'format'), [['key-import', null, undefined]]);
  assert.deepEqual(imported('unknown', 'algorithm'), [['key-import', null, undefined]]);
  assert.deepEqual(imported(jwk('oct', undefined, "k: 'k'"), 'algorithm'), [['key-import', null, undefined]]);
  assert.equal(operations('export {};\ncrypto.subtle.importKey(...args);')[0].algorithm, null);
});
