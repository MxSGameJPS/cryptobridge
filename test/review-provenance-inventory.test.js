import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inventoryReviewTree, reviewProvenanceInventory } from '../scripts/review-provenance-inventory.js';

const revision = 'a'.repeat(40);
const first = 'b'.repeat(40);
const second = 'c'.repeat(40);
const entry = (blob, path, mode = '100644') => mode + ' blob ' + blob + '\t' + path + '\0';

test('review inventory groups exact objects but never infers common rights', () => {
  const listing = entry(second, 'reviews/third.txt') + entry(first, 'reviews/z.md') + entry(first, 'reviews/a.md', '100755');
  const report = inventoryReviewTree(listing, revision);
  assert.deepEqual([report.files, report.uniqueBlobs, report.repeatedGroups, report.repeatedOccurrences], [3, 2, 1, 1]);
  assert.equal(report.rightsEstablished, false);
  assert.deepEqual(report.groups[0].entries, [
    { path: 'reviews/a.md', mode: '100755', rights: 'unresolved' },
    { path: 'reviews/z.md', mode: '100644', rights: 'unresolved' }
  ]);
  assert.deepEqual(inventoryReviewTree(entry(first, 'reviews/a.md', '100755') + entry(first, 'reviews/z.md') + entry(second, 'reviews/third.txt'), revision), report);
});

test('review inventory rejects ambiguous paths, links, non-blobs and incomplete records', () => {
  const valid = entry(first, 'reviews/a.md');
  for (const invalid of [valid.slice(0, -1), valid + valid, entry(first, 'reviews/../x'), entry(first, 'other/x'),
    entry(first, 'reviews/link', '120000'), entry(first, 'reviews/a\nb'), entry('b'.repeat(64), 'reviews/x'),
    '160000 commit ' + first + '\treviews/submodule\0', '']) {
    assert.throws(() => inventoryReviewTree(invalid, revision));
  }
  assert.throws(() => inventoryReviewTree(valid, 'main'));
  assert.throws(() => reviewProvenanceInventory('--help'));
});
