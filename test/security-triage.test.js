import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const read = async name => JSON.parse(await readFile(new URL('../reviews/security-analysis/' + name, import.meta.url), 'utf8'));

test('security triage summary agrees with its confirmed findings and pending decisions', async () => {
  const triage = await read('2026-12-15-triage.json');
  const ids = [...triage.regularExpressions.confirmed, ...triage.algorithmicComplexity.confirmed].map(item => item.id);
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

test('source candidate retains private manifests, exact lock version and independent Runtime', async () => {
  const manifest = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  const lock = JSON.parse(await readFile(new URL('../package-lock.json', import.meta.url), 'utf8'));
  const triage = await read('2026-12-15-triage.json');
  const historical = JSON.parse(await readFile(new URL('../reviews/npm-publication-0.1.0.json', import.meta.url), 'utf8'));
  const { runtimeVersion } = await import('../scripts/runtime-package.js');
  assert.equal(triage.correctiveReleaseProposal.version, '0.1.1');
  assert.equal(manifest.version, '0.1.2');
  assert.equal(lock.version, manifest.version);
  assert.equal(lock.packages[''].version, manifest.version);
  assert.equal(manifest.private, true);
  assert.equal(manifest.publishConfig, undefined);
  assert.equal(runtimeVersion, historical.packages[1].version);
  assert.notEqual(runtimeVersion, manifest.version);
  assert.equal(historical.futurePublicationAuthorized, false);
  assert.equal(historical.phase2Authorized, false);
});

test('CR-01 and the individual test-only CodeQL proposal remain visible without accepting residual risk', async () => {
  const triage = await read('2026-12-15-triage.json');
  assert.equal(triage.algorithmicComplexity.confirmed[0].cwe, 'CWE-407');
  assert.equal(triage.algorithmicComplexity.confirmed[0].cvss.status, 'proposal; pending maintainer decision');
  assert.equal(triage.codeql.dispositions.find(item => item.ids.includes(67)).disposition, 'proposed-test-only');
  assert.match(triage.fileSystemRace.additionalMitigation.limitations, /No atomic snapshot/);
});
