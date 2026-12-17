import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { analyzeSource } from '../packages/scanner/semantic.js';

const fixtures = new URL('../reviews/claude-opus-fase1-r4-evidence/fixtures/fp/', import.meta.url);

test('R4-03 removes noise for the two original direct exported random references', async () => {
  for (const id of ['f02', 'f05']) {
    const source = await readFile(new URL(id + '/a.mjs', fixtures), 'utf8');
    const result = analyzeSource('fixture.mjs', source);
    assert.equal(result.status, 'parsed', id);
    assert.equal(result.escapedCryptoBinding, undefined, id);
    assert.equal(result.unresolvedCryptoAcquisition, undefined, id);
  }
});

test('R4-03 preserves uncertainty for algorithm-bearing, indirect and opaque transfers', () => {
  for (const source of [
    "import { createHash } from 'node:crypto'; export const deps = { hash: createHash };",
    "import { randomBytes } from 'node:crypto'; consume(randomBytes);",
    "import { randomUUID } from 'node:crypto'; export const gen = randomUUID.bind(null);",
    "import { randomBytes } from 'node:crypto'; export const gen = randomBytes.constructor;",
    "import { randomBytes } from 'node:crypto'; export let gen = randomBytes;",
    "import * as c from 'node:crypto'; export const gen = c;"
  ]) {
    const result = analyzeSource('fixture.mjs', source);
    assert.equal(result.status, 'parsed', source);
    assert.equal(result.escapedCryptoBinding, true, source);
  }
});

test('cached binding resolution preserves aliases and shadowed names across source contexts', () => {
  for (let index = 0; index < 5; index++) {
    const native = analyzeSource('fixture.mjs',
      "import { createHash as h } from 'node:crypto'; h('sha256'); consume(h);");
    assert.equal(native.escapedCryptoBinding, true);
    assert.deepEqual(native.operations.map(item => item.algorithm), ['SHA-256']);
    const unrelated = analyzeSource('fixture.mjs',
      "import { createHash as h } from 'other'; consume(h);");
    assert.equal(unrelated.escapedCryptoBinding, undefined);
    assert.deepEqual(unrelated.operations, []);
  }
});
