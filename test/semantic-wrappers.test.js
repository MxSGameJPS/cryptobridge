import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource, createSourceResolver } from '../packages/scanner/semantic.js';

function analyze(source, files = {}) {
  const lookup = createSourceResolver(new Map(Object.entries({ ...files, 'main.js': source })));
  const result = analyzeSource('main.js', source, lookup);
  assert.equal(result.status, 'parsed');
  return result.operations;
}

test('resolves direct and nested wrappers with ordered source locations', () => {
  const operations = analyze([
    "import { hash } from './helpers.js';",
    "hash('256', Buffer.from('data'));",
    "hash('512', Buffer.from('data'));"
  ].join('\n'), {
    'helpers.js': "import { digest } from './crypto.js'; export const hash = (suffix, data) => digest('sha' + suffix, data);",
    'crypto.js': "import { createHash } from 'node:crypto'; export const digest = (name, data) => createHash(name);"
  });
  assert.deepEqual(operations.map(item => item.algorithm), ['SHA-256', 'SHA-512']);
  for (const operation of operations) {
    assert.equal(operation.method, 'createHash');
    assert.equal(operation.purpose, 'hash');
    assert.equal(operation.confidence, 'static-call');
    assert.deepEqual(operation.wrapperTrace.map(item => item.file), ['helpers.js', 'crypto.js']);
    assert.ok(operation.wrapperTrace.every(item => item.line > 0 && item.column > 0));
  }
});

test('preserves direct operation evidence and does not resolve dynamic inputs', () => {
  const operations = analyze([
    "import { createHash } from 'node:crypto';",
    "const hash = name => createHash(name);",
    "hash('sha256');",
    "hash(process.env.HASH);"
  ].join('\n'));
  assert.equal(operations.length, 3);
  assert.equal(operations[0].algorithm, null);
  assert.equal(operations[0].wrapperTrace, undefined);
  assert.equal(operations[1].algorithm, 'SHA-256');
  assert.equal(operations[2].algorithm, null);
  assert.equal(operations[2].wrapperTrace.length, 1);
});

test('does not follow unsupported, shadowed or recursive wrappers', () => {
  const operations = analyze([
    "import { createHash } from 'node:crypto';",
    "const wrapped = name => createHash(name);",
    "let mutable = name => createHash(name);",
    "const asyncHash = async name => createHash(name);",
    "const effect = name => { console.log(name); return createHash(name); };",
    "const loop = name => loop(name);",
    "mutable('sha256');",
    "asyncHash('sha256');",
    "effect('sha256');",
    "loop('sha256');",
    "wrapped?.('sha256');",
    "wrapped(...['sha256']);",
    "function shadow(wrapped) { wrapped('sha256'); }"
  ].join('\n'));
  assert.equal(operations.length, 4);
  assert.ok(operations.every(item => item.algorithm === null && !item.wrapperTrace));
});

test('stops cyclic imported wrappers and resolves simple Web Crypto options', () => {
  const operations = analyze([
    "import { cycle } from './a.js';",
    "const digest = (name, bytes) => crypto.subtle.digest({ name }, bytes);",
    "cycle('SHA-256');",
    "digest('SHA-384', bytes);"
  ].join('\n'), {
    'a.js': "import { next } from './b.js'; export const cycle = name => next(name);",
    'b.js': "import { cycle } from './a.js'; export const next = name => cycle(name);"
  });
  assert.equal(operations.length, 2);
  assert.equal(operations[0].algorithm, null);
  assert.equal(operations[1].algorithm, 'SHA-384');
  assert.equal(operations[1].library, 'webcrypto');
});

test('reports only source values contributing to the resolved algorithm', () => {
  const operations = analyze([
    "import { hash } from './helpers.js';",
    "import { algorithm } from './algorithm.js';",
    "import { unrelated } from './other.js';",
    "hash(algorithm, unrelated);"
  ].join('\n'), {
    'helpers.js': "import { createHash } from 'node:crypto'; export const hash = (name, data) => createHash(name);",
    'algorithm.js': "export const algorithm = 'sha256';",
    'other.js': "export const unrelated = 'text';"
  });
  assert.equal(operations[0].algorithm, 'SHA-256');
  assert.deepEqual(operations[0].valueSources, ['algorithm.js']);
  assert.deepEqual(operations[0].wrapperTrace.map(item => item.file), ['helpers.js']);
});

test('preserves conditional candidates through imported wrappers and contributing sources', () => {
  const operations = analyze([
    "import { hash } from './helpers.js';",
    "import { prefix } from './prefix.js';",
    "import { unrelated } from './other.js';",
    "let suffix; if (flag) suffix = '256'; else suffix = '512';",
    "const saved = suffix;",
    "hash(prefix + saved, unrelated);"
  ].join('\n'), {
    'helpers.js': "import { digest } from './crypto.js'; export const hash = (name, bytes) => digest(name, bytes);",
    'crypto.js': "import { createHash } from 'node:crypto'; export const digest = (name, bytes) => createHash(name);",
    'prefix.js': "export const prefix = 'sha';",
    'other.js': "export const unrelated = 'payload';"
  });
  assert.equal(operations.length, 1);
  assert.equal(operations[0].algorithm, null);
  assert.deepEqual(operations[0].possibleAlgorithms, ['SHA-256', 'SHA-512']);
  assert.equal(operations[0].possibleAlgorithmsIncomplete, false);
  assert.deepEqual(operations[0].valueSources, ['prefix.js']);
  assert.deepEqual(operations[0].wrapperTrace.map(item => item.file), ['helpers.js', 'crypto.js']);
});
