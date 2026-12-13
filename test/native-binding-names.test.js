import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { possibleNativeName } from '../packages/scanner/native-binding-names.js';
import ts from 'typescript';

test('native name prefilter retains all recognized native declarations and transfers', () => {
  for (const source of [
    "import c from 'crypto'; consume(c);",
    "import * as ns from 'node:crypto'; export { ns };",
    "import { createHash as h } from 'node:crypto'; export const obj = { h };",
    "const c = require('node:crypto'); consume(c);",
    "function f() { const { createHash: h } = require('crypto'); consume(h); }",
    "const { 'createHash': h } = require('node:crypto'); consume(h);",
    "const { createHash } = require('node:crypto'); export const obj = { createHash };",
    "consume(crypto);",
    "import { webcrypto as wc } from 'node:crypto'; consume(wc);",
    "import { subtle as s } from 'node:crypto'; consume(s);",
    "import { createHash as h } from 'node:crypto'; export { h as digest };"
  ]) {
    const result = analyzeSource('fixture.mjs', source);
    assert.equal(result.status, 'parsed', source);
    assert.equal(result.escapedCryptoBinding, true, source);
  }
});

test('native name prefilter never substitutes syntactic names for symbol identity', () => {
  for (const source of [
    "import { createHash as h } from 'node:crypto'; h('sha256'); function f(h) { consume(h); }",
    "function f(require) { const c = require('crypto'); consume(c); }",
    "import { createHash as h } from 'other'; consume(h);",
    "import type { KeyObject as K } from 'node:crypto'; let key: K;",
    "const crypto = fake; consume(crypto);"
  ]) {
    const result = analyzeSource('fixture.ts', source);
    assert.equal(result.status, 'parsed', source);
    assert.equal(result.escapedCryptoBinding, undefined, source);
  }
});

test('native name prefilter falls back without dropping names when its walk budget is exhausted', () => {
  const source = ts.createSourceFile('large.js', 'x;'.repeat(50001), ts.ScriptTarget.Latest, true);
  assert.equal(possibleNativeName(source, 'otherwise-absent'), true);
});
