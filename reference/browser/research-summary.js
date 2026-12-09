import assert from 'node:assert/strict';

function checkedCount(value) {
  assert.ok(Number.isSafeInteger(value?.total) && value.total > 0 &&
    Number.isSafeInteger(value.passed) && value.passed >= 0 && value.passed <= value.total,
  'Invalid observation count');
  return { passed: value.passed, total: value.total, failed: value.total - value.passed };
}

function sumCounts(first, second) {
  const a = checkedCount(first);
  const b = checkedCount(second);
  return { passed: a.passed + b.passed, total: a.total + b.total, failed: a.failed + b.failed };
}

export function summarizeWebkitObservation(row) {
  assert.ok(typeof row?.playwrightVersion === 'string' && typeof row.declaredRevision === 'string');
  const ed25519 = sumCounts(row.shared?.ed25519, row.fresh?.ed25519);
  const p256 = sumCounts(row.shared?.p256, row.fresh?.p256);
  const samples = checkedCount(row.requiredSamples);
  const fixed = checkedCount(row.fixedBridge);
  return {
    playwrightVersion: row.playwrightVersion, declaredRevision: row.declaredRevision,
    ed25519, p256, samples, fixed,
    requiredPassed: samples.failed === 0 && fixed.failed === 0,
    nativeGenerationFailuresObserved: ed25519.failed > 0 || p256.failed > 0,
    nativeSpkiLimitationObserved: row.nativeSpkiLimitation === 'DataError'
  };
}
