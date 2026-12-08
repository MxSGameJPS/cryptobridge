import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compareCliBridge } from '../scripts/claude-cli-bridge-check.js';

function fixture(mode) {
  const blocked = 'exit 1; blocked=1; possibleBlocked=0';
  return [
    ...['G-00', 'G-01', 'G-02', 'G-03', 'G-04', 'G-07', 'G-08', 'G-09'].map(id => [id, blocked]),
    ['G-05', 'exit ' + (mode === 'strict' ? 2 : 0) + '; blocked=0; possibleBlocked=0'],
    ['G-06', 'exit 2; blocked=0; possibleBlocked=1'],
    ['G-10', 'exit 3; stderr="CryptoBridge: arguments or operation failed.\nUsage: check"'],
    ['G-11', 'exit 2; stderr="CryptoBridge: source analysis failed (ENOENT)."'],
    ['G-12', 'exit 0; stderr=""'], ['G-13', 'exit 0'],
    ['B-01', 'original=true; malleated=true; distinctBytes=true'], ['B-02', 'false'],
    ['B-03', '{"truncated":false,"empty":false,"flipped":false,"nonCanonicalS":false}'],
    ['B-04', 'no-throw; equal=false; len=32'], ['B-05', 'throws:ERR_CRYPTO_OPERATION_FAILED'],
    ['B-06', 'rejected: Missing provider method: encapsulate'], ['B-07', '48 bytes'],
    ['B-08', 'rejected: Suite not authorized for this operation'],
    ['B-09', '{"0":true,"255":true,"256":"throws:RangeError"}']
  ].map(([id, observed]) => ({ id, observed }));
}

test('Claude replay compares all 23 outcomes in each explicit gate mode', () => {
  for (const mode of ['strict', 'investigative']) {
    const result = compareCliBridge(fixture(mode), mode);
    assert.equal(result.comparisons.length, 23);
    assert.equal(result.passed, true);
  }
  assert.equal(compareCliBridge(fixture('investigative'), 'strict').passed, false);
  assert.throws(() => compareCliBridge([], 'unknown'), TypeError);
});

test('every altered outcome fails even when all probe identities are present', () => {
  for (const mode of ['strict', 'investigative']) {
    for (const row of fixture(mode)) {
      const changed = fixture(mode).map(item => item.id === row.id ? { ...item, observed: 'unexpected' } : item);
      const result = compareCliBridge(changed, mode);
      assert.equal(result.passed, false, row.id);
      assert.deepEqual(result.comparisons.filter(item => !item.passed).map(item => item.id), [row.id]);
    }
  }
});

test('missing, duplicated and unexpected probe identities fail closed', () => {
  const rows = fixture('strict');
  assert.equal(compareCliBridge(rows.slice(1), 'strict').passed, false);
  assert.equal(compareCliBridge([...rows.slice(1), rows[1]], 'strict').passed, false);
  assert.equal(compareCliBridge([...rows, { id: 'G-99', observed: 'exit 0' }], 'strict').passed, false);
  assert.equal(compareCliBridge([...rows, null], 'strict').passed, false);
});
