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

export function summarizeGenerationParameterEvidence(observation) {
  const identity = observation?.referenceIdentity;
  const revisions = { '1.56.1': '2215', '1.57.0': '2227' };
  assert.ok(Object.hasOwn(revisions, identity?.playwrightVersion) &&
    revisions[identity.playwrightVersion] === identity.declaredRevision &&
    identity.browserName === 'webkit' && identity.declaredBrowserVersion === '26.0',
    'Invalid reference identity');
  assert.ok(Number.isSafeInteger(observation.jobId) && observation.jobId > 0, 'Invalid job identity');
  assert.ok(Array.isArray(observation.contexts) && observation.contexts.length === 2, 'Invalid contexts');
  const keys = ['ed25519:false', 'ed25519:true', 'p256:false', 'p256:true'];
  const totals = Object.fromEntries(keys.map(key => [key, { passed: 0, total: 0, failed: 0 }]));
  for (const [index, context] of observation.contexts.entries()) {
    assert.ok(context.contextIndex === index && Array.isArray(context.rows) &&
      context.rows.length === keys.length, 'Invalid context');
    const seen = new Set();
    for (const row of context.rows) {
      const key = row.algorithm + ':' + row.extractable;
      assert.ok(typeof row.extractable === 'boolean' && keys.includes(key) && !seen.has(key),
        'Invalid generation condition');
      seen.add(key);
      const counts = checkedCount(row);
      assert.ok(counts.total === 256 && Array.isArray(row.failures) && row.failures.length === counts.failed,
        'Invalid generation counts');
      const indices = new Set();
      for (const failure of row.failures) {
        assert.ok(Number.isSafeInteger(failure.index) && failure.index >= 0 &&
          failure.index < counts.total && !indices.has(failure.index) &&
          ['native', 'key-contract'].includes(failure.stage) &&
          ['OperationError', 'DataError', 'NotSupportedError', 'InvalidAccessError', 'TypeError',
            'Error', 'SyntaxError', 'SecurityError', 'InvalidStateError', 'AbortError',
            'OtherError', 'KeyContractMismatch'].includes(failure.error) &&
          (failure.error !== 'KeyContractMismatch' || failure.stage === 'key-contract'),
          'Invalid failure evidence');
        indices.add(failure.index);
      }
      for (const field of ['passed', 'total', 'failed']) totals[key][field] += counts[field];
    }
  }
  return { declaredRevision: identity.declaredRevision, conditions: totals,
    total: Object.values(totals).reduce((n, row) => n + row.total, 0),
    failed: Object.values(totals).reduce((n, row) => n + row.failed, 0) };
}
