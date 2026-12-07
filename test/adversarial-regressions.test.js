import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { scan } from '../packages/scanner/index.js';

test('review CB-14 seeded semantic corpus preserves supported calls and rejects shadowed receivers', () => {
  let state = 0x43524231;
  function next(n) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) % n;
  }
  const families = [['md5', 'MD5'], ['sha1', 'SHA-1'], ['sha256', 'SHA-256']];
  const spaces = [' ', '\n', ' /* fixture */ ', '\t'];
  for (let i = 0; i < 120; i++) {
    const [value, expected] = families[next(families.length)];
    const name = 'c' + i;
    const space = spaces[next(spaces.length)];
    const quote = next(2) ? '"' : "'";
    const literal = quote + value + quote;
    const method = next(2) ? '.createHash' : "['createHash']";
    const call = name + method + '(' + space + literal + space + ');';
    const positive = 'import * as ' + name + " from 'node:crypto';" + space + call;
    const negative = 'function f(' + name + ') {' + space + call + '}';
    for (const [source, algorithms] of [[positive, [expected]], [negative, []]]) {
      const result = analyzeSource('fixture.mjs', source);
      assert.equal(result.status, 'parsed', source);
      assert.deepEqual(result.operations.map(item => item.algorithm), algorithms, source);
    }
    const broken = positive.slice(0, next(positive.length));
    const partial = analyzeSource('fixture.mjs', broken);
    assert.ok(['parsed', 'syntax-error'].includes(partial.status) || partial.operations.length === 0);
    assert.ok(partial.operations.every(item => item.algorithm === expected || item.algorithm === null));
  }
});

test('review CB-14 bounds oversized files and reports depth truncation', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-boundary-'));
  try {
    await writeFile(join(root, 'large.js'), ' '.repeat(1024 * 1024 + 1));
    await writeFile(join(root, 'small.js'), "require('crypto').createHash('md5');");
    const deep = Array(66).fill('d').join('/');
    await mkdir(join(root, deep), { recursive: true });
    await writeFile(join(root, deep, 'hidden.js'), "require('crypto').createHash('sha1');");
    const result = await scan(root);
    assert.equal(result.coverage.truncated, true);
    assert.ok(result.skipped.includes('large.js'));
    assert.ok(result.skipped.includes(Array(65).fill('d').join('/')));
    assert.deepEqual(result.operations.map(item => item.algorithm), ['MD5']);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('review CB-14 bounds aggregate source bytes independently of lexical matches', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-snapshot-budget-'));
  try {
    const data = ' '.repeat(1024 * 1024);
    for (let i = 0; i < 33; i++) {
      await writeFile(join(root, String(i).padStart(2, '0') + '.json'), data);
    }
    const result = await scan(root, { maxDurationMs: 120000 });
    assert.equal(result.coverage.truncated, true);
    assert.equal(result.coverage.sourceBytes, 32 * 1024 * 1024);
    assert.equal(result.coverage.filesRead, 32);
    assert.deepEqual(result.skipped, ['32.json']);
    assert.equal(result.findings.length, 0);
    assert.equal(result.operations.length, 0);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
