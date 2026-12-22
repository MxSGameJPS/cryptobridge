import assert from 'node:assert/strict';

export const currentWebKitReference = Object.freeze({
  packageVersion: '2.54.5-1~deb13u1', browserVersion: '2.54.5'
});
export const historicalWebKitReference = Object.freeze({
  packageVersion: '2.54.3-1~deb13u1', browserVersion: '2.54.3'
});

export function assertPatchedWebKitEvidence(report, reference = currentWebKitReference) {
  assert.ok(reference === currentWebKitReference || reference === historicalWebKitReference,
    'Unreviewed WebKit reference');
  assert.equal(report.packageVersion, reference.packageVersion);
  assert.equal(report.enginePackage, report.packageVersion);
  assert.equal(report.browserVersion, reference.browserVersion);
  assert.deepEqual(report.fixedWidth.map(row => row.id),
    ['control', 'signature-s-leading-zero', 'public-leading-zero', 'signature-r-leading-zero']);
  for (const row of report.fixedWidth) {
    for (const status of [row.native, row.bridge, row.alternateFormats?.raw, row.alternateFormats?.jwk]) {
      assert.equal(status?.status, 'passed', row.id);
    }
  }
  assert.equal(report.samples.length, 28);
  for (const [index, row] of report.samples.entries()) {
    assert.equal(row.index, index);
    assert.equal(row.contextIndex, index < 16 ? 0 : 1 + Math.floor((index - 16) / 4));
    assert.equal(row.status, 'passed');
    assert.deepEqual(row.results.map(item => item.id), ['ed25519', 'ecdsa-p256-sha256']);
    assert.ok(row.results.every(item => item.status === 'passed' && item.browserToNodeVerified === true));
  }
  assert.equal(report.observations.length, 4);
  for (const [index, observation] of report.observations.entries()) {
    assert.equal(observation.contextIndex, index);
    assert.deepEqual(observation.rows.map(row => [row.algorithm, row.extractable]),
      [['ed25519', false], ['ed25519', true], ['p256', false], ['p256', true]]);
    for (const row of observation.rows) {
      assert.equal(row.total, 256);
      assert.equal(row.passed, row.total);
      assert.deepEqual(row.failures, []);
    }
  }
}
