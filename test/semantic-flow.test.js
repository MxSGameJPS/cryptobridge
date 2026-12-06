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
