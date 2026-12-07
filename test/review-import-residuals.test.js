import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource, createSourceResolver } from '../packages/scanner/semantic.js';

function analyze(file, source, additional = {}) {
  const lookup = createSourceResolver(new Map(Object.entries({ ...additional, [file]: source })));
  const result = analyzeSource(file, source, lookup);
  assert.equal(result.status, 'parsed');
  return result.operations[0];
}

const source = "import { createHash } from 'node:crypto'; import { name } from './barrel.mjs'; createHash(name);";

test('review OK-15 follows explicit named literal re-exports and records every source', () => {
  const operation = analyze('app.mjs', source, {
    'barrel.mjs': "export { digest as name } from './middle.mjs';",
    'middle.mjs': "export { algorithm as digest } from './config.mjs';",
    'config.mjs': "export const algorithm = 'md5';"
  });
  assert.equal(operation.algorithm, 'MD5');
  assert.deepEqual(operation.valueSources, ['barrel.mjs', 'config.mjs', 'middle.mjs']);
  for (const files of [
    { 'barrel.mjs': "export { name } from './cycle.mjs';", 'cycle.mjs': "export { name } from './barrel.mjs';" },
    { 'barrel.mjs': "export * from './config.mjs';", 'config.mjs': "export const name = 'md5';" },
    { 'barrel.mjs': "export { name } from './config.mjs';", 'config.mjs': "export let name = 'md5';" },
    { 'barrel.mjs': "export { name } from '../outside.mjs';" }
  ]) assert.equal(analyze('app.mjs', source, files).algorithm, null);
});

test('review OK-16 resolves nonescaping literal enum member and rejects mutation', () => {
  const prefix = "import { createHash } from 'node:crypto'; ";
  assert.equal(analyze('app.ts', prefix + "enum H { A = 'md5' } createHash(H.A);").algorithm, 'MD5');
  for (const body of [
    "enum H { A = 'md5' } H.A = other; createHash(H.A);",
    "enum H { A = 'md5' } mutate(H); createHash(H.A);",
    "export enum H { A = 'md5' } createHash(H.A);",
    "enum H { A = dynamic } createHash(H.A);"
  ]) assert.equal(analyze('app.ts', prefix + body).algorithm, null);
});

test('review OK-23 resolves unique TypeScript extension substitutions without guessing extensionless imports', () => {
  const code = "import { createHash } from 'node:crypto'; import { name } from './config.js'; createHash(name);";
  const files = { 'config.ts': "export const name = 'md5';" };
  const operation = analyze('app.ts', code, files);
  assert.equal(operation.algorithm, 'MD5');
  assert.deepEqual(operation.valueSources, ['config.ts']);
  assert.equal(analyze('app.mjs', code, files).algorithm, null);
  assert.equal(analyze('app.ts', code, { ...files, 'config.tsx': "export const name = 'sha256';" }).algorithm, null);
  assert.equal(analyze('app.mjs', code.replace('./config.js', './config'), { 'config.js': files['config.ts'] }).algorithm, null);
});

test('named TypeScript reexports use the same bounded extension substitution as imports', () => {
  const code = "import { createHash } from 'node:crypto'; import { name } from './barrel.js'; createHash(name);";
  const files = {
    'barrel.ts': "export { digest as name } from './middle.js';",
    'middle.ts': "export { algorithm as digest } from './config.js';",
    'config.ts': "export const algorithm = 'md5';"
  };
  const resolved = analyze('app.ts', code, files);
  assert.equal(resolved.algorithm, 'MD5');
  assert.deepEqual(resolved.valueSources, ['barrel.ts', 'config.ts', 'middle.ts']);
  assert.equal(analyze('app.ts', code, {
    ...files, 'config.tsx': "export const algorithm = 'sha256';"
  }).algorithm, null);
  assert.equal(analyze('app.ts', code, {
    ...files, 'middle.ts': "export { algorithm as digest } from './config';"
  }).algorithm, null);
  assert.equal(analyze('app.ts', code, {
    ...files, 'middle.ts': "export { algorithm as digest } from '../config.js';"
  }).algorithm, null);
  assert.equal(analyze('app.ts', code, {
    ...files, 'middle.ts': "export { name as digest } from './barrel.js';"
  }).algorithm, null);
  assert.equal(analyze('app.ts', code, {
    ...files, 'config.js': "export const algorithm = 'sha256';"
  }).algorithm, 'SHA-256');
});
