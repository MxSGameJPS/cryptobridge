import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const read = async name => JSON.parse(await readFile(new URL('../reviews/security-analysis/' + name, import.meta.url), 'utf8'));

test('security triage summary agrees with its confirmed findings and pending decisions', async () => {
  const triage = await read('2026-12-15-triage.json');
  const ids = triage.regularExpressions.confirmed.map(item => item.id);
  assert.deepEqual(triage.confirmedExploitable.ids, ids);
  assert.equal(triage.confirmedExploitable.count, ids.length);
  for (const id of ids) assert.ok(triage.limitations.includes(id), id);
  assert.doesNotMatch(triage.limitations, /no vulnerability was confirmed/i);
  assert.equal(triage.maintainerAcceptance, 'pending');
  assert.equal(triage.regularExpressions.confirmed[0].cvss.status, 'proposal; pending maintainer decision');
  assert.match(triage.correctiveReleaseProposal.status, /publication not authorized/);
});

test('expression analysis record keeps separate and complete result groups', async () => {
  const { before, after } = await read('2026-12-15-recheck.json');
  const total = totals => Object.values(totals).reduce((sum, value) => sum + value, 0);
  assert.equal(total(before.totals), 256);
  assert.equal(total(after.totals), 256);
  assert.equal(before.vulnerable.length, before.totals.vulnerable);
  for (const group of ['safeByAutomaton', 'safeByFuzzing', 'vulnerable', 'inconclusive', 'notAnalyzed']) {
    assert.equal(after[group].length, after.totals[group], group);
  }
});
