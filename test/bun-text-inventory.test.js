import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { bunTextPackages } from '../packages/inventory/bun-text.js';
import { inventory } from '../packages/inventory/index.js';
import { migrationWorklist } from '../packages/migration/evidence.js';

const known = new Set(['jose', '@noble/hashes']);
const sample = `{
  // generated fixture
  "lockfileVersion": 1,
  "workspaces": { "": { "dependencies": { "jose": "^5" } } },
  "packages": {
    "jose": ["jose@5.1.2", "", {}, "sha512-test"],
    "other/jose": ["jose@4.0.1", "https://private.invalid/secret", {}, "sha512-other"],
    "@noble/hashes": ["@noble/hashes@1.2.3", "", {}, "sha512-hashes"],
    "another/jose": ["jose@5.1.2", "", {}, "sha512-test"],
    "alias": ["jose@9.9.9", "", {}, "sha512-alias"],
    "bad/jose": ["jose@file:../outside", {}],
    "jose/other": ["jose@8.0.0", "", {}, "sha512-wrong"],
    "unrelated": ["unrelated@1.0.0", "", {}, "sha512-no"],
  },
}`;

test('Bun text v1 extracts selected registry tuple versions and omits metadata', () => {
  const packages = bunTextPackages(sample, known);
  assert.deepEqual(packages.map(({ name, version }) => [name, version]), [
    ['@noble/hashes', '1.2.3'], ['jose', '4.0.1'], ['jose', '5.1.2']
  ]);
  assert.ok(packages.every(item => item.file === 'bun.lock'));
  assert.doesNotMatch(JSON.stringify(packages), /private\.invalid|secret|sha512|outside|9\.9\.9|8\.0\.0/);
});

test('Bun text rejects duplicate and malformed JSONC and bounds nested input', () => {
  assert.equal(bunTextPackages(sample.replace('"lockfileVersion": 1', '"lockfileVersion": 2'), known), undefined);
  assert.equal(bunTextPackages('{}', known), undefined);
  for (const source of [
    '{"lockfileVersion":1,"packages":{},"packages":{}}',
    '{"lockfileVersion":1,"packages":{"jose":[],"j\\u006fse":[]}}',
    "{'lockfileVersion':1,'packages':{}}",
    '{lockfileVersion:1,"packages":{}}',
    '{"lockfileVersion":0x1,"packages":{}}',
    '{"lockfileVersion":1,"packages":{"jose":[,]}}',
    '{"lockfileVersion":1,"packages":{}} {}',
    '{"lockfileVersion":1,"packages":{}} /*',
    '['.repeat(65) + ']'.repeat(65)
  ]) assert.throws(() => bunTextPackages(source, known), undefined, source.slice(0, 100));
});

test('Bun evidence is partial and binary lockfiles remain unsupported', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-bun-'));
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'bun.lock'), sample);
    await writeFile(join(root, 'bun.lockb'), Buffer.from([0, 255, 1]));
    const result = await inventory(root);
    assert.deepEqual(result.lockfiles, [
      { file: 'bun.lock', status: 'partial' }, { file: 'bun.lockb', status: 'unsupported' }
    ]);
    assert.deepEqual(result.resolved, []);
    assert.equal(result.graph, null);
    assert.equal(result.lockfilePackages.length, 3);
    const plan = migrationWorklist({ inventory: result, coverage: { truncated: false } });
    assert.equal(plan.incomplete, true);
    assert.equal(plan.lockfilePackages.length, 3);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
