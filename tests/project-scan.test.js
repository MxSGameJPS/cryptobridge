import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { scan } from '../packages/scanner/index.js';

async function fixture(files, run) {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-project-'));
  try {
    for (const [name, source] of Object.entries(files)) {
      const path = join(root, name);
      await mkdir(join(path, '..'), { recursive: true });
      await writeFile(path, source);
    }
    await run(await scan(root));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test('resolves explicitly imported constants across files', async () => {
  await fixture({
    'config/base.js': "export const suffix = '256';",
    'config/auth.js': "import { suffix } from './base.js'; export const algorithm = 'ES' + suffix;",
    'src/auth.js': "import jwt from 'jsonwebtoken'; import { algorithm as selected } from '../config/auth.js'; jwt.sign(payload, key, { algorithm: selected });"
  }, result => {
    assert.equal(result.semanticSkipped.length, 0);
    assert.equal(result.operations.length, 1);
    assert.equal(result.operations[0].algorithm, 'P-256');
    assert.deepEqual(result.operations[0].valueSources, ['config/auth.js', 'config/base.js']);
  });
});

test('does not resolve mutable exports, missing files or cyclic imports', async () => {
  await fixture({
    'a.js': "import { b } from './b.js'; export const a = b;",
    'b.js': "import { a } from './a.js'; export const b = a;",
    'config.js': "export let hash = 'md5';",
    'auth.js': "import { createHash } from 'node:crypto'; import { a } from './a.js'; import { hash } from './config.js'; import { missing } from './missing.js'; createHash(a); createHash(hash); createHash(missing);"
  }, result => {
    assert.equal(result.operations.length, 3);
    assert.ok(result.operations.every(item => item.algorithm === null && !item.valueSources));
  });
});

test('does not resolve a target from an excluded directory', async () => {
  await fixture({
    'node_modules/config/index.js': "export const hash = 'md5';",
    'auth.js': "import { createHash } from 'node:crypto'; import { hash } from './node_modules/config/index.js'; createHash(hash);"
  }, result => {
    assert.equal(result.operations[0].algorithm, null);
    assert.equal(result.coverage.excludedDirectories, 1);
  });
});
