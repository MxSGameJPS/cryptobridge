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

test('resolves direct and alias writes but rejects mutable bindings, exports and escaping records', () => {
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
  ]), [null, 'MD5', null, null, 'MD5']);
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
    "delete config.name;", "config.name++;",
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

test('tracks direct field writes, literal bracket keys and constant snapshots', () => {
  assert.deepEqual(analyze([
    "import { createHash } from 'node:crypto';",
    "const config = { name: 'sha256', other: 'sha1' };",
    "createHash(config.name);",
    "config['name'] = 'sha512';",
    "const previous = config.name;",
    "config.other = 'md5';",
    "createHash(config.name);",
    "createHash(config.other);",
    "config.name = process.env.HASH;",
    "createHash(config.name);",
    "config.name = 'sha384';",
    "createHash(config.name);",
    "createHash(previous);"
  ]), ['SHA-256', 'SHA-512', 'MD5', null, 'SHA-384', 'SHA-512']);
});

test('tracks local field writes inside a single function block', () => {
  assert.deepEqual(analyze([
    "import { createHash } from 'node:crypto';",
    "function run() {",
    "  const config = { name: 'sha256' };",
    "  config.name = 'sha512';",
    "  createHash(config.name);",
    "}"
  ]), ['SHA-512']);
});

test('rejects ambiguous writes, aliases, captures and full-object escapes', () => {
  for (const extra of [
    "if (flag) config.name = 'md5';",
    "let alias = config; alias.name = 'md5';",
    "const key = 'name'; config[key] = 'md5';",
    "function change() { config.name = 'md5'; }",
    "config.extra = 'sha1';",
    "unknown(config);",
    "export { config };",
    "eval(source);"
  ]) {
    assert.deepEqual(analyze([
      "import { createHash } from 'node:crypto';",
      "const config = { name: 'sha256' };",
      "config.name = 'sha512';",
      extra,
      "createHash(config.name);"
    ]), [null], extra);
  }
});

test('does not use the ordered field resolver for whole-object options', () => {
  assert.deepEqual(analyze([
    "const options = { name: 'SHA-256' };",
    "options.name = 'SHA-512';",
    "crypto.subtle.digest(options, data);"
  ]), [null]);
});

test('tracks writes through several const aliases in source order', () => {
  assert.deepEqual(analyze([
    "import { createHash } from 'node:crypto';",
    "const config = { name: 'sha256', other: 'sha1' };",
    "const alias = config;",
    "const second = alias;",
    "const sibling = config;",
    "createHash(second.name);",
    "alias.name = 'sha512';",
    "const snapshot = sibling.name;",
    "createHash(config.name);",
    "second['name'] = 'md5';",
    "createHash(sibling.name);",
    "createHash(snapshot);",
    "createHash(alias.other);"
  ]), ['SHA-256', 'SHA-512', 'MD5', 'SHA-512', 'SHA-1']);
});

test('rejects writes or escapes through any alias in the group', () => {
  for (const extra of [
    "unknown(alias);",
    "export { alias as settings };",
    "if (flag) alias.name = 'md5';",
    "alias.name += '512';",
    "delete alias.name;",
    "function mutate() { alias.name = 'md5'; }",
    "let other = alias;",
    "Object.assign(alias, source);",
    "alias[dynamic] = 'md5';"
  ]) {
    assert.deepEqual(analyze([
      "import { createHash } from 'node:crypto';",
      "const config = { name: 'sha256' };",
      "const alias = config;",
      "alias.name = 'sha512';",
      extra,
      "createHash(config.name);",
      "createHash(alias.name);"
    ]), [null, null], extra);
  }
});

test('rejects alias groups exceeding the supported binding limit', () => {
  const aliases = Array.from({ length: 8 }, (_, i) =>
    'const a' + i + ' = ' + (i ? 'a' + (i - 1) : 'config') + ';');
  assert.deepEqual(analyze([
    "import { createHash } from 'node:crypto';",
    "const config = { name: 'sha256' };",
    ...aliases,
    "a7.name = 'sha512';",
    "createHash(config.name);",
    "createHash(a7.name);"
  ]), [null, null]);
});

test('joins identical field assignments and preserves earlier snapshots', () => {
  assert.deepEqual(analyze([
    "import { createHash } from 'node:crypto';",
    "const config = { name: 'sha1', other: 'md5' };",
    "const settings = config;",
    "const snapshot = settings.name;",
    "createHash(config.name);",
    "if (flag) { settings.name = 'sha256'; } else settings['name'] = 'sha256';",
    "createHash(config.name);",
    "createHash(settings.name);",
    "createHash(snapshot);",
    "createHash(settings.other);"
  ]), ['SHA-1', 'SHA-256', 'SHA-256', 'SHA-1', 'MD5']);
});

test('divergent field assignments stay unknown until overwritten', () => {
  assert.deepEqual(analyze([
    "import { createHash } from 'node:crypto';",
    "const config = { name: 'sha256', other: 'sha384' };",
    "const alias = config;",
    "if (flag) config.name = 'md5'; else config.name = 'sha512';",
    "createHash(alias.name);",
    "createHash(alias.other);",
    "const snapshot = config.name;",
    "alias.name = 'sha256';",
    "createHash(config.name);",
    "createHash(snapshot);"
  ]), [null, 'SHA-384', 'SHA-256', null]);
});

test('does not guess a field when a branch supplies a dynamic value', () => {
  assert.deepEqual(analyze([
    "import { createHash } from 'node:crypto';",
    "const config = { name: 'sha256' };",
    "if (flag) config.name = 'sha512'; else config.name = process.env.HASH;",
    "createHash(config.name);",
    "config.name = 'sha384';",
    "createHash(config.name);"
  ]), [null, 'SHA-384']);
});

test('rejects branch shapes beyond the bounded shared-record join', () => {
  for (const conditional of [
    "if (flag) config.name = 'sha512';",
    "if (flag) config.name = 'sha512'; else other.name = 'sha512';",
    "if (flag) config.name = 'sha512'; else config.other = 'sha512';",
    "if (flag) { config.name = 'sha512'; log(); } else config.name = 'sha512';",
    "if (flag) config.name = 'sha512'; else if (other) config.name = 'sha512';",
    "if (config.name) config.name = 'sha512'; else config.name = 'sha512';",
    "if (flag) config.name = 'sha512'; else config.name += '512';",
    "if (flag) { config.name = 'sha512'; createHash(config.name); } else config.name = 'sha512';"
  ]) {
    const result = analyze([
      "import { createHash } from 'node:crypto';",
      "const config = { name: 'sha256', other: 'sha1' };",
      "const alias = config;",
      "const other = { name: 'sha256' };",
      conditional,
      "createHash(config.name);"
    ]);
    assert.ok(result.length > 0, conditional);
    assert.ok(result.every(value => value === null), conditional);
  }
});

test('joins writes through different aliases of the same validated record', () => {
  assert.deepEqual(analyze([
    "import { createHash } from 'node:crypto';",
    "const config = { name: 'sha1', other: 'sha384' };",
    "const left = config;",
    "const right = config;",
    "const snapshot = right.name;",
    "if (flag) left.name = 'sha256'; else right['name'] = 'sha256';",
    "createHash(config.name);",
    "createHash(right.name);",
    "createHash(left.other);",
    "createHash(snapshot);",
    "if (flag) config.name = 'md5'; else left.name = 'sha512';",
    "createHash(right.name);",
    "right.name = 'sha384';",
    "createHash(config.name);"
  ]), ['SHA-256', 'SHA-256', 'SHA-384', 'SHA-1', null, 'SHA-384']);
});

test('rejects joins involving unrelated, mutable, late or escaping bindings', () => {
  for (const [setup, branch, after] of [
    ["const alias = { name: 'sha256' };", "if (flag) config.name = 'sha512'; else alias.name = 'sha512';", ""],
    ["let alias = config;", "if (flag) config.name = 'sha512'; else alias.name = 'sha512';", ""],
    ["", "if (flag) config.name = 'sha512'; else alias.name = 'sha512';", "const alias = config;"],
    ["const alias = config;", "if (flag) config.name = 'sha512'; else alias.name = 'sha512';", "unknown(alias);"],
    ["const alias = config;", "if (flag) config.name = 'sha512'; else alias.name = 'sha512';", "export { alias };"],
    ["const alias = config;", "if (flag) config.name = 'sha512'; else alias.other = 'sha512';", ""]
  ]) {
    assert.deepEqual(analyze([
      "import { createHash } from 'node:crypto';",
      "const config = { name: 'sha256', other: 'sha384' };",
      setup, branch, after, "createHash(config.name);"
    ]), [null], branch + ' ' + setup + ' ' + after);
  }
});
