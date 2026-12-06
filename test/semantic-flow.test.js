import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';

function analyze(lines) {
  const source = ["import { createHash } from 'node:crypto';", ...lines].join('\n');
  return analyzeSource('app.js', source).operations.map(operation => operation.algorithm);
}

test('tracks literal assignments and constant snapshots in source order', () => {
  assert.deepEqual(analyze([
    "let name = 'sha256';",
    "createHash(name);",
    "name = 'sha512';",
    "const snapshot = name;",
    "name = 'md5';",
    "createHash(snapshot);",
    "createHash(name);",
    "name = process.env.DIGEST;",
    "createHash(name);",
    "name = 'sha384';",
    "createHash(name);"
  ]), ['SHA-256', 'SHA-512', 'MD5', null, 'SHA-384']);
});

test('tracks straight-line local variables inside a function', () => {
  assert.deepEqual(analyze([
    "function digest() {",
    "  let name;",
    "  name = 'sha256';",
    "  createHash(name);",
    "  name = 'sha512';",
    "  createHash(name);",
    "}"
  ]), ['SHA-256', 'SHA-512']);
});

test('leaves branching, captured, exported and compound assignments unresolved', () => {
  for (const extra of [
    "if (flag) name = 'md5';",
    "for (const item of items) { name = item; }",
    "function mutate() { name = 'md5'; }",
    "name += '512';",
    "export { name };",
    "eval(source);",
    "unknown(name);"
  ]) {
    assert.deepEqual(analyze([
      "let name = 'sha256';",
      "name = 'sha512';",
      extra,
      "createHash(name);"
    ]), [null], extra);
  }
});

test('merges equivalent branches and preserves earlier constant snapshots', () => {
  assert.deepEqual(analyze([
    "let name = 'sha1';",
    "const before = name;",
    "createHash(name);",
    "if (flag) { name = 'sha256'; } else { name = 'sha256'; }",
    "createHash(name);",
    "createHash(before);"
  ]), ['SHA-1', 'SHA-256', 'SHA-1']);
});

test('divergent branches remain unknown until a later definite assignment', () => {
  assert.deepEqual(analyze([
    "let name = 'sha256';",
    "createHash(name);",
    "if (flag) name = 'md5'; else name = 'sha512';",
    "createHash(name);",
    "const ambiguous = name;",
    "name = 'sha384';",
    "createHash(name);",
    "createHash(ambiguous);"
  ]), ['SHA-256', null, 'SHA-384', null]);
});

test('unknown branch values are never inferred as a definite algorithm', () => {
  assert.deepEqual(analyze([
    "let name = 'sha256';",
    "if (flag) name = 'sha512'; else name = process.env.HASH;",
    "createHash(name);",
    "name = 'sha384';",
    "createHash(name);"
  ]), [null, 'SHA-384']);
});

test('rejects unsupported branch shapes, reads and writes', () => {
  for (const conditional of [
    "if (flag) { name = 'sha256'; log(); } else name = 'sha256';",
    "if (flag) name = 'sha256'; else if (other) name = 'sha256';",
    "if (name) name = 'sha256'; else name = 'sha256';",
    "if (flag) name = 'sha256'; else name += '256';",
    "if (flag) { name = 'sha256'; createHash(name); } else name = 'sha256';"
  ]) {
    const algorithms = analyze([
      "let name = 'sha1';",
      conditional,
      "createHash(name);"
    ]);
    assert.ok(algorithms.length > 0, conditional);
    assert.ok(algorithms.every(value => value === null), conditional);
  }
});
