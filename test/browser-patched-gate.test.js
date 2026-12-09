import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assertPatchedWebKitEvidence } from '../reference/browser/patched-gate.js';

function fixture() {
  const passed = { status: 'passed' };
  return { packageVersion: '2.54.3-1~deb13u1', enginePackage: '2.54.3-1~deb13u1', browserVersion: '2.54.3',
    fixedWidth: ['control', 'signature-s-leading-zero', 'public-leading-zero', 'signature-r-leading-zero']
      .map(id => ({ id, native: { ...passed }, bridge: { ...passed }, alternateFormats: { raw: { ...passed }, jwk: { ...passed } } })),
    samples: Array.from({ length: 28 }, (_, index) => ({ index, contextIndex: index < 16 ? 0 : 1 + Math.floor((index - 16) / 4), status: 'passed',
      results: ['ed25519', 'ecdsa-p256-sha256'].map(id => ({ id, status: 'passed', browserToNodeVerified: true })) })),
    observations: Array.from({ length: 4 }, (_, contextIndex) => ({ contextIndex,
      rows: [['ed25519', false], ['ed25519', true], ['p256', false], ['p256', true]]
        .map(([algorithm, extractable]) => ({ algorithm, extractable, total: 256, passed: 256, failures: [] })) }))
  };
}

test('patched WebKit candidate gate requires every generation, native vector and interoperability sample', () => {
  assert.doesNotThrow(() => assertPatchedWebKitEvidence(fixture()));
  for (const mutate of [
    r => { r.packageVersion = '2.54.0'; },
    r => { r.browserVersion = '26.0'; },
    r => { r.enginePackage = '2.54.0'; },
    r => { r.samples[15].contextIndex = 1; },
    r => { r.fixedWidth[2].native.status = 'failed'; },
    r => { r.fixedWidth[0].alternateFormats.raw.status = 'failed'; },
    r => { r.samples.pop(); },
    r => { r.samples[0].results[1].browserToNodeVerified = false; },
    r => { r.observations.pop(); },
    r => { r.observations[0].rows[0].passed--; },
    r => { r.observations[0].rows[1].extractable = false; },
    r => { r.observations[0].rows[0].failures.push({ index: 0, error: 'OperationError' }); }
  ]) {
    const report = fixture(); mutate(report);
    assert.throws(() => assertPatchedWebKitEvidence(report));
  }
});
