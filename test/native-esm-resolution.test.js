import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { scan } from '../packages/scanner/index.js';

test('original OK-24 preserves native ESM runtime rejection while following a unique static source', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-native-esm-'));
  try {
    await writeFile(join(root, 'package.json'), '{"type":"module"}');
    await writeFile(join(root, 'c.js'), "export const A = 'md5';");
    const source = "import { createHash } from 'node:crypto';\nimport { A } from './c';\ncreateHash(A);";
    const entry = join(root, 'a.mjs');
    await writeFile(entry, source);
    const native = spawnSync(process.execPath, [entry], { encoding: 'utf8', timeout: 10000 });
    assert.ifError(native.error);
    assert.equal(native.status, 1);
    assert.match(native.stderr, /ERR_MODULE_NOT_FOUND/);
    const inferred = await scan(root);
    assert.deepEqual(inferred.operations.map(item => [item.file, item.algorithm, item.valueSources]),
      [['a.mjs', 'MD5', ['c.js']]]);
    await writeFile(entry, source.replace('./c', './c.js'));
    const explicit = spawnSync(process.execPath, [entry], { encoding: 'utf8', timeout: 10000 });
    assert.ifError(explicit.error);
    assert.equal(explicit.status, 0, explicit.stderr);
    const resolved = await scan(root);
    assert.deepEqual(resolved.operations.map(item => [item.file, item.algorithm, item.valueSources]),
      [['a.mjs', 'MD5', ['c.js']]]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
