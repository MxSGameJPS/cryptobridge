import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { scan } from '../packages/scanner/index.js';
import { analyzeSource, createSourceResolver } from '../packages/scanner/semantic.js';

const source = "const { createHash } = require('crypto'); const { A: name } = require('./c'); createHash(name);";
const config = "module.exports = { A: 'md5', B: 'sha256' };";

async function inspect(files, options = {}, file = 'a.js') {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-cjs-'));
  try {
    for (const [name, content] of Object.entries(files)) {
      const path = join(root, name);
      await mkdir(dirname(path), { recursive: true });
      await writeFile(path, content);
    }
    const result = await scan(root, options);
    const operation = result.operations.find(item => item.file === file && item.method === 'createHash');
    assert.ok(operation, file);
    return operation;
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test('N-09 resolves literal CommonJS destructuring from an enumerated local source', async () => {
  const operation = await inspect({ 'a.js': source, 'c.js': config });
  assert.equal(operation.algorithm, 'MD5');
  assert.deepEqual(operation.valueSources, ['c.js']);
  const nested = await inspect({ 'src/a.cjs': source.replace('./c', '../config/c'), 'config/c.js': config }, {}, 'src/a.cjs');
  assert.equal(nested.algorithm, 'MD5');
  assert.deepEqual(nested.valueSources, ['config/c.js']);
});

test('CommonJS lookup declines exact shadow entries, excluded sources and missing enumeration evidence', async () => {
  assert.equal((await inspect({ 'a.js': source, 'c.js': config, c: "module.exports = { A: 'sha256' };" })).algorithm, null);
  assert.equal((await inspect({ 'a.js': source, 'c.js': config }, { exclude: ['c.js'] })).algorithm, null);
  const lookup = createSourceResolver(new Map([['a.js', source], ['c.js', config]]));
  assert.equal(analyzeSource('a.js', source, lookup).operations[0].algorithm, null);
});

test('CommonJS literal export rejects mutation, duplicate keys, computed fields and effects', async () => {
  for (const target of [
    config + " module.exports.A = 'sha256';",
    "module.exports = { A: 'md5', A: 'sha256' };",
    "module.exports = { ['A']: 'md5' };",
    "module.exports = { A: dynamic };",
    "module.exports = { A: 'md5', ...other };",
    "module.exports = { A: 'md5', __proto__: 'x' };",
    "module.exports = { get A() { return 'md5'; } };",
    "sideEffect(); " + config
  ]) assert.equal((await inspect({ 'a.js': source, 'c.js': target })).algorithm, null, target);
});

test('CommonJS inference does not extend native ESM or mutable and nested destructuring', async () => {
  const esm = "import { createHash } from 'node:crypto'; import { A } from './c'; createHash(A);";
  assert.equal((await inspect({ 'a.mjs': esm, 'c.js': config }, {}, 'a.mjs')).algorithm, null);
  assert.equal((await inspect({ 'a.js': source.replace('const { A: name }', 'let { A: name }'), 'c.js': config })).algorithm, null);
  const nested = "const { createHash } = require('crypto'); function f(require) { const { A: name } = require('./c'); createHash(name); }";
  assert.equal((await inspect({ 'a.js': nested, 'c.js': config })).algorithm, null);
});
