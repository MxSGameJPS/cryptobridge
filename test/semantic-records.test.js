import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource, createSourceResolver } from '../packages/scanner/semantic.js';

function analyze(lines, files = {}) {
  const source = lines.join('\n');
  const lookup = createSourceResolver(new Map(Object.entries({ ...files, 'main.js': source })));
  const result = analyzeSource('main.js', source, lookup);
  assert.equal(result.status, 'parsed');
  return result.operations.map(operation => operation.algorithm);
}

test('resolves single-use local records and const aliases', () => {
  assert.deepEqual(analyze([
    "import { createHash, generateKeyPairSync } from 'node:crypto';",
    "const config = { hash: 'sha256' };",
    "const alias = config;",
    "createHash(alias.hash);",
    "const name = 'SHA-384';",
    "const options = { name };",
    "crypto.subtle.digest(options, data);",
    "const curve = { namedCurve: 'prime256v1' };",
    "generateKeyPairSync('ec', curve);",
    "createHash(({ hash: 'sha512' })['hash']);"
  ]), ['SHA-256', 'SHA-384', 'P-256', 'SHA-512']);
});

test('resolves JWT options and string property inputs to wrappers', () => {
  assert.deepEqual(analyze([
    "import jwt from 'jsonwebtoken';",
    "import { createHash } from 'node:crypto';",
    "const options = { algorithm: 'ES256' };",
    "jwt.sign(payload, key, options);",
    "const digest = name => createHash(name);",
    "const config = { name: 'sha256' };",
    "digest(config.name);"
  ]), ['P-256', null, 'SHA-256']);
});

test('does not infer algorithms from mutable, exported or escaping records', () => {
  assert.deepEqual(analyze([
    "import { createHash } from 'node:crypto';",
    "let mutable = { name: 'sha256' };",
    "createHash(mutable.name);",
    "const changed = { name: 'sha256' };",
    "changed.name = 'md5';",
    "createHash(changed.name);",
    "const escaped = { name: 'sha256' };",
    "unknown(escaped);",
    "createHash(escaped.name);",
    "export const exported = { name: 'sha256' };",
    "createHash(exported.name);",
    "const aliased = { name: 'sha256' };",
    "const alias = aliased;",
    "alias.name = 'md5';",
    "createHash(aliased.name);"
  ]), Array(5).fill(null));
});

test('rejects unsupported object shapes and external objects', () => {
  assert.deepEqual(analyze([
    "import { createHash } from 'node:crypto';",
    "import { config } from './config.js';",
    "createHash(config.name);",
    "createHash(({ name: 'sha256', ...other }).name);",
    "createHash(({ get name() { return 'sha256'; } }).name);",
    "createHash(({ ['name']: 'sha256' }).name);",
    "createHash(({ name: 'sha256', name: 'md5' }).name);",
    "createHash(({ __proto__: other, name: 'sha256' }).name);"
  ], { 'config.js': "export const config = { name: 'sha256' };" }), Array(6).fill(null));
});

test('does not resolve local objects in files containing eval', () => {
  assert.deepEqual(analyze([
    "import { createHash } from 'node:crypto';",
    "const config = { name: 'sha256' };",
    "eval(source);",
    "createHash(config.name);"
  ]), [null]);
});

test('resolves multiple literal property reads and single-use alias chains', () => {
  assert.deepEqual(analyze([
    "import { createHash } from 'node:crypto';",
    "const settings = { first: 'sha256', second: 'sha512' };",
    "const config = settings;",
    "const name = config.first;",
    "createHash(name);",
    "createHash(config['second']);",
    "createHash(config.first);"
  ]), ['SHA-256', 'SHA-512', 'SHA-256']);
});

test('rejects multi-use records with writes, escapes or unrecognized reads', () => {
  for (const statement of [
    "config.name = 'md5';", "delete config.name;", "config.name++;",
    "Object.assign(config, other);", "unknown(config);",
    "config.name();", "const copy = config;", "export { config };",
    "const key = 'name'; unknown(config[key]);"
  ]) {
    assert.deepEqual(analyze([
      "import { createHash } from 'node:crypto';",
      "const config = { name: 'sha256' };",
      statement,
      "createHash(config.name);"
    ]), [null], statement);
  }
});

test('rejects reused records containing nonliteral fields or duplicate keys', () => {
  for (const initializer of [
    "{ name: 'sha256', nested: {} }",
    "{ name: 'sha256', other: compute() }",
    "{ name: 'sha256', name: 'md5' }"
  ]) {
    assert.deepEqual(analyze([
      "import { createHash } from 'node:crypto';",
      "const config = " + initializer + ";",
      "createHash(config.name);",
      "createHash(config.name);"
    ]), [null, null]);
  }
});
