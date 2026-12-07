import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource, createSourceResolver } from '../packages/scanner/semantic.js';

function analyze(source, files = {}) {
  const lookup = createSourceResolver(new Map(Object.entries({ ...files, 'main.js': source })));
  const result = analyzeSource('main.js', source, lookup);
  assert.equal(result.status, 'parsed');
  return result.operations;
}

test('resolves local string helpers and template expressions without executing them', () => {
  const operations = analyze([
    "import { createHash } from 'node:crypto';",
    "const digestName = (prefix, suffix) => prefix + suffix;",
    "const format = value => { return `sha${value}`; };",
    "createHash(digestName('sha', '256'));",
    "createHash(format('512'));"
  ].join('\n'));
  assert.deepEqual(operations.map(item => item.algorithm), ['SHA-256', 'SHA-512']);
});

test('resolves explicit imported helpers with nested source provenance', () => {
  const operations = analyze([
    "import { createHash } from 'node:crypto';",
    "import { digestName as digest } from './config.js';",
    "createHash(digest('256'));"
  ].join('\n'), {
    'config.js': "import { prefix } from './prefix.js'; export const digestName = suffix => prefix + suffix;",
    'prefix.js': "export const prefix = 'sha';"
  });
  assert.equal(operations.length, 1);
  assert.equal(operations[0].algorithm, 'SHA-256');
  assert.deepEqual(operations[0].valueSources, ['config.js', 'prefix.js']);
});

test('does not guess mutable, dynamic, recursive, async or side-effectful helpers', () => {
  const operations = analyze([
    "import { createHash } from 'node:crypto';",
    "let mutable = x => 'sha' + x;",
    "const effect = x => { console.log(x); return 'sha' + x; };",
    "const asyncName = async x => 'sha' + x;",
    "const recursive = x => recursive(x);",
    "const defaulted = (x = '256') => 'sha' + x;",
    "const rest = (...x) => 'sha256';",
    "const normal = x => 'sha' + x;",
    "createHash(mutable('256'));",
    "createHash(effect('256'));",
    "createHash(asyncName('256'));",
    "createHash(recursive('256'));",
    "createHash(defaulted('256'));",
    "createHash(rest('256'));",
    "createHash(normal(process.env.DIGEST));",
    "createHash(normal(...['256']));",
    "createHash(normal?.('256'));",
    "function shadow(normal) { createHash(normal('256')); }"
  ].join('\n'));
  assert.equal(operations.length, 10);
  assert.ok(operations.every(item => item.algorithm === null));
});

test('bounds recursive imports and rejects unsupported paths', () => {
  const operations = analyze([
    "import { createHash } from 'node:crypto';",
    "import { name } from './a.js';",
    "import { missing } from './missing';",
    "createHash(name('256'));",
    "createHash(missing('256'));"
  ].join('\n'), {
    'a.js': "import { next } from './b.js'; export const name = x => next(x);",
    'b.js': "import { name } from './a.js'; export const next = x => name(x);"
  });
  assert.deepEqual(operations.map(item => item.algorithm), [null, null]);
});

test('propagates one conditional argument through local and imported string helpers', () => {
  const operations = analyze([
    "import { createHash } from 'node:crypto';",
    "import { digestName } from './config.js';",
    "const format = suffix => digestName(suffix);",
    "let suffix; if (flag) suffix = '256'; else suffix = '512';",
    "const saved = suffix;",
    "createHash(format(saved));"
  ].join('\n'), {
    'config.js': "import { prefix } from './prefix.js'; export const digestName = suffix => prefix + suffix;",
    'prefix.js': "export const prefix = 'sha';"
  });
  assert.equal(operations.length, 1);
  assert.equal(operations[0].algorithm, null);
  assert.deepEqual(operations[0].possibleAlgorithms, ['SHA-256', 'SHA-512']);
  assert.equal(operations[0].possibleAlgorithmsIncomplete, false);
  assert.deepEqual(operations[0].valueSources, ['config.js', 'prefix.js']);
});

test('preserves partial candidates returned by a simple helper', () => {
  const operations = analyze([
    "import { createHash } from 'node:crypto';",
    "const digest = (prefix, suffix) => prefix + suffix;",
    "let suffix; if (flag) suffix = '256'; else suffix = process.env.SUFFIX;",
    "const saved = suffix;",
    "createHash(digest('sha', saved));"
  ].join('\n'));
  assert.equal(operations[0].algorithm, null);
  assert.deepEqual(operations[0].possibleAlgorithms, ['SHA-256']);
  assert.equal(operations[0].possibleAlgorithmsIncomplete, true);
});

test('rejects multiple varying arguments, recursion and unsupported helper forms', () => {
  const operations = analyze([
    "import { createHash } from 'node:crypto';",
    "const digest = (prefix, suffix) => prefix + suffix;",
    "const recursive = x => recursive(x);",
    "const asyncName = async x => 'sha' + x;",
    "const effect = x => { console.log(x); return 'sha' + x; };",
    "const defaults = (x = '256') => 'sha' + x;",
    "let prefix; if (flag) prefix = 'sha'; else prefix = 'md';",
    "let suffix; if (flag) suffix = '256'; else suffix = '5';",
    "const a = prefix; const b = suffix;",
    "createHash(digest(a, b));",
    "createHash(recursive(b));",
    "createHash(asyncName(b));",
    "createHash(effect(b));",
    "createHash(defaults(b));",
    "createHash(digest?.('sha', b));"
  ].join('\n'));
  assert.equal(operations.length, 6);
  assert.ok(operations.every(item => item.algorithm === null && !item.possibleAlgorithms));
});
