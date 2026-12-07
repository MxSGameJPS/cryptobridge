import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';

test('resolves a constant expression passed to JWT signing', () => {
  const result = analyzeSource('auth.js', [
    "import jwt from 'jsonwebtoken';",
    "const algorithm = 'ES' + '256';",
    "jwt.sign(payload, key, { algorithm: algorithm });"
  ].join('\n'));
  assert.equal(result.status, 'parsed');
  assert.equal(result.operations.length, 1);
  assert.equal(result.operations[0].algorithm, 'P-256');
  assert.equal(result.operations[0].purpose, 'signature');
  assert.equal(result.operations[0].line, 3);
});

test('distinguishes imports from shadowed names and comments', () => {
  const result = analyzeSource('auth.js', [
    "import jwt from 'jsonwebtoken';",
    "// jwt.sign(payload, key, { algorithm: 'ES256' });",
    "function unrelated(jwt) { jwt.sign(payload, key, { algorithm: 'ES256' }); }",
    "jwt.sign(payload, key, { algorithm: 'RS256' });"
  ].join('\n'));
  assert.equal(result.operations.length, 1);
  assert.equal(result.operations[0].algorithm, 'RSA');
});

test('recognizes named and namespace imports from Node crypto', () => {
  const result = analyzeSource('keys.ts', [
    "import { createHash as digest } from 'node:crypto';",
    "import * as crypto from 'crypto';",
    "const hash: string = 'sha256';",
    "digest(hash);",
    "crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });"
  ].join('\n'));
  assert.equal(result.status, 'parsed');
  assert.deepEqual(result.operations.map(op => op.algorithm), ['SHA-256', 'P-256']);
});

test('does not guess dynamic or overwritten options', () => {
  const result = analyzeSource('auth.js', [
    "import jwt from 'jsonwebtoken';",
    "jwt.sign(payload, key, { algorithm: process.env.JWT_ALG });",
    "jwt.sign(payload, key, { algorithm: 'ES256', ...options });",
    "jwt.sign(payload, key, { algorithm: 'ES256', algorithm: 'RS256' });"
  ].join('\n'));
  assert.equal(result.operations.length, 3);
  assert.ok(result.operations.every(op => op.algorithm === null));
});

test('records verification allowlist algorithms separately', () => {
  const result = analyzeSource('verify.js', "import jwt from 'jsonwebtoken'; jwt.verify(token, key, { algorithms: ['ES256', 'RS256'] });");
  assert.deepEqual(result.operations.map(op => op.algorithm), ['P-256', 'RSA']);
});

test('malformed input has explicit parse status', () => {
  assert.equal(analyzeSource('broken.js', 'const x = ;').status, 'parse-error');
});

test('recognizes CommonJS destructuring and namespace access', () => {
  const result = analyzeSource('hash.cjs', [
    "const { createHash: digest } = require('node:crypto');",
    "const crypto = require('crypto');",
    "digest('sha256');",
    "crypto.createHash('md5');"
  ].join('\n'));
  assert.deepEqual(result.operations.map(op => op.algorithm), ['SHA-256', 'MD5']);
});

test('ignores a locally declared require function', () => {
  const result = analyzeSource('hash.js', "function require(name) { return {}; } const crypto = require('crypto'); crypto.createHash('md5');");
  assert.equal(result.operations.length, 0);
});

test('recognizes global Web Crypto without confusing shadowed objects', () => {
  const result = analyzeSource('browser.js', [
    "globalThis.crypto.subtle.digest('SHA-256', data);",
    "crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);",
    "function example(crypto) { crypto.subtle.digest('SHA-1', data); }"
  ].join('\n'));
  assert.deepEqual(result.operations.map(op => op.algorithm), ['SHA-256', 'AES-GCM']);
});

test('review CB-01 recognizes idiomatic crypto receivers', () => {
  for (const source of [
    "require('crypto').createHash('md5');",
    "import * as crypto from 'node:crypto'; const c = crypto; c.createHash('md5');",
    "import crypto from 'node:crypto'; crypto['createHash']('md5');",
    "import crypto from 'node:crypto'; const { createHash } = crypto; createHash('md5');",
    "const c = await import('node:crypto'); c.createHash('md5');",
    "(await import('node:crypto')).createHash('md5');",
    "const { createHash: digest } = await import('node:crypto'); digest('md5');"
  ]) {
    const result = analyzeSource('app.mjs', source);
    assert.equal(result.status, 'parsed', source);
    assert.deepEqual(result.operations.map(item => item.algorithm), ['MD5'], source);
  }
});

test('review CB-01 recognizes imported and global Web Crypto receivers', () => {
  for (const source of [
    "import { webcrypto } from 'node:crypto'; await webcrypto.subtle.digest('SHA-1', data);",
    "import { subtle } from 'node:crypto'; await subtle.digest('SHA-1', data);",
    "window.crypto.subtle.digest('SHA-1', data);",
    "self['crypto']['subtle']['digest']('SHA-1', data);",
    "const s = crypto.subtle; s.digest('SHA-1', data);",
    "import * as c from 'node:crypto'; c.webcrypto.subtle.digest('SHA-1', data);"
  ]) {
    const result = analyzeSource('app.mjs', source);
    assert.equal(result.status, 'parsed', source);
    assert.deepEqual(result.operations.map(item => item.algorithm), ['SHA-1'], source);
    assert.equal(result.operations[0].library, 'webcrypto', source);
  }
});

test('review CB-01 refuses unsafe receiver aliases and unrelated objects', () => {
  for (const source of [
    "function require(name) { return {}; } require('crypto').createHash('md5');",
    "function f(window) { window.crypto.subtle.digest('SHA-1', data); }",
    "import * as crypto from 'node:crypto'; let c = crypto; c.createHash('md5');",
    "import crypto from 'node:crypto'; const c = crypto; c.createHash = fake; c.createHash('md5');",
    "import crypto from 'node:crypto'; const c = crypto; crypto.createHash = fake; c.createHash('md5');",
    "import crypto from 'node:crypto'; const c = crypto; unknown(c); c.createHash('md5');",
    "import crypto from 'node:crypto'; const c = crypto; export { c }; c.createHash('md5');",
    "import crypto from 'node:crypto'; crypto[method]('md5');",
    "const c = await import(moduleName); c.createHash('md5');",
    "const c = { createHash() {} }; c.createHash('md5');"
  ]) {
    const result = analyzeSource('app.mjs', source);
    assert.equal(result.status, 'parsed', source);
    assert.deepEqual(result.operations, [], source);
  }
});

test('spread arguments do not supply a definite positional algorithm', () => {
  const result = analyzeSource('app.mjs', "import { createHash } from 'node:crypto'; createHash(...args, 'md5');");
  assert.equal(result.operations.length, 1);
  assert.equal(result.operations[0].algorithm, null);
});
