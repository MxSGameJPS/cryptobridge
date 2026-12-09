import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { summarizeWebkitObservation, summarizeGenerationParameterEvidence } from '../reference/browser/research-summary.js';

const evidence = JSON.parse(await readFile(new URL('../reference/browser/webkit-research-1.json', import.meta.url), 'utf8'));

test('historical WebKit evidence separates mandatory success from native failures', () => {
  const rows = evidence.observations.map(summarizeWebkitObservation);
  assert.deepEqual(rows.map(row => row.ed25519), [
    { passed: 253, total: 256, failed: 3 }, { passed: 252, total: 256, failed: 4 }
  ]);
  for (const row of rows) {
    assert.equal(row.requiredPassed, true);
    assert.equal(row.nativeGenerationFailuresObserved, true);
    assert.equal(row.nativeSpkiLimitationObserved, true);
    assert.deepEqual(row.p256, { passed: 256, total: 256, failed: 0 });
  }
});

test('WebKit research summary rejects invalid counts and does not mask failed mandatory samples', () => {
  const row = structuredClone(evidence.observations[0]);
  row.requiredSamples.passed = 15;
  assert.equal(summarizeWebkitObservation(row).requiredPassed, false);
  for (const passed of [-1, 129, 0.5, NaN]) {
    const invalid = structuredClone(row);
    invalid.shared.ed25519.passed = passed;
    assert.throws(() => summarizeWebkitObservation(invalid), /Invalid observation count/);
  }
});

test('second WebKit experiment retains failed candidate suite and successful baseline', async () => {
  const second = JSON.parse(await readFile(new URL('../reference/browser/webkit-research-2.json', import.meta.url), 'utf8'));
  const [baseline, candidate] = second.observations.map(summarizeWebkitObservation);
  assert.equal(baseline.requiredPassed, true);
  assert.equal(baseline.nativeGenerationFailuresObserved, false);
  assert.equal(candidate.requiredPassed, false);
  assert.deepEqual(candidate.ed25519, { passed: 254, total: 256, failed: 2 });
  assert.equal(candidate.nativeGenerationFailuresObserved, true);
  assert.equal(candidate.nativeSpkiLimitationObserved, true);
});

const parameters = JSON.parse(await readFile(new URL('../reference/browser/webkit-parameters-3.json', import.meta.url), 'utf8'));

test('third WebKit research experiment preserves all observed parameter conditions and failures', () => {
  const rows = parameters.observations.map(summarizeGenerationParameterEvidence);
  assert.deepEqual(rows.map(row => row.declaredRevision), ['2215', '2227']);
  assert.deepEqual(rows.map(row => row.total), [2048, 2048]);
  assert.deepEqual(rows.map(row => row.failed), [11, 5]);
  assert.deepEqual(rows.map(row => Object.values(row.conditions).map(item => item.passed)),
    [[508, 505, 512, 512], [510, 509, 512, 512]]);
  for (const observation of parameters.observations) {
    assert.ok(observation.contexts.flatMap(context => context.rows).flatMap(row => row.failures)
      .every(failure => failure.stage === 'native' && failure.error === 'OperationError'));
  }
});

test('parameter evidence rejects missing conditions and inconsistent or duplicated failure records', () => {
  for (const change of [
    row => { row.contexts.pop(); },
    row => { row.contexts[1].contextIndex = 0; },
    row => { row.contexts[0].rows[1] = structuredClone(row.contexts[0].rows[0]); },
    row => { row.contexts[0].rows[0].passed++; },
    row => { row.contexts[0].rows[0].failures[1].index = row.contexts[0].rows[0].failures[0].index; },
    row => { row.contexts[0].rows[0].failures[0].index = 256; },
    row => { row.contexts[0].rows[0].failures[0].error = 'arbitrary data'; },
    row => { row.referenceIdentity.declaredRevision = '2227'; }
  ]) {
    const row = structuredClone(parameters.observations[0]);
    change(row);
    assert.throws(() => summarizeGenerationParameterEvidence(row));
  }
});
