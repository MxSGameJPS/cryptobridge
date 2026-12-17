import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { compareBaselineLocks } from '../scripts/check-baseline-lock.js';

test('historical resource comparisons allow only consistent project release versions', async () => {
  const lock = JSON.parse(await readFile(new URL('../package-lock.json', import.meta.url), 'utf8'));
  const baseline = structuredClone(lock);
  baseline.version = '0.1.0';
  baseline.packages[''].version = baseline.version;
  assert.doesNotThrow(() => compareBaselineLocks(lock, baseline));
  assert.equal(baseline.version, '0.1.0');
  for (const mutate of [
    value => { value.packages[''].version = '0.0.0'; },
    value => { value.packages[''].dependencies.typescript = '0.0.0'; },
    value => { value.packages['node_modules/typescript'].integrity = 'different'; },
    value => { value.packages['node_modules/typescript'].version = '0.0.0'; },
    value => { value.packages['node_modules/typescript'].resolved = 'different'; },
    value => { value.packages[''].engines.node = '>=20'; }
  ]) {
    const changed = structuredClone(baseline);
    mutate(changed);
    assert.throws(() => compareBaselineLocks(lock, changed));
  }
});
