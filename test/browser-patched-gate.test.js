import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { assertPatchedWebKitEvidence, currentWebKitReference, historicalWebKitReference } from '../reference/browser/patched-gate.js';

function fixture() {
  const passed = { status: 'passed' };
  return { ...currentWebKitReference, enginePackage: currentWebKitReference.packageVersion,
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
    r => { Object.assign(r, historicalWebKitReference, { enginePackage: historicalWebKitReference.packageVersion }); },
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

test('current WebKit exact identity matches both isolated Debian package pins', async () => {
  const dockerfile = await readFile(new URL('../reference/browser/webkitgtk.Dockerfile', import.meta.url), 'utf8');
  assert.equal(currentWebKitReference.packageVersion, '2.54.5-1~deb13u1');
  assert.equal(currentWebKitReference.browserVersion, '2.54.5');
  for (const name of ['webkitgtk-webdriver', 'libwebkit2gtk-4.1-0']) {
    assert.ok(dockerfile.includes(name + '=' + currentWebKitReference.packageVersion));
  }
});

const readEvidence = async name => JSON.parse(await readFile(new URL('../reference/browser/' + name, import.meta.url), 'utf8'));

test('mandatory WebKitGTK log transcription satisfies the strict gate and retains provenance', async () => {
  const report = await readEvidence('webkitgtk-ci-1394.json');
  assert.equal(report.schemaVersion, '1.0');
  assert.equal(report.sourceRevision, 'ce064c1089af164860e4694fd55c5ca525e1506b');
  assert.equal(report.runId, 48228889682);
  assert.equal(report.jobId, 148047414809);
  assert.equal(report.artifactId, 16249755912);
  assert.match(report.artifactSha256, /^[a-f0-9]{64}$/);
  assert.equal(report.result, 'success');
  assert.throws(() => assertPatchedWebKitEvidence(report));
  assertPatchedWebKitEvidence(report, historicalWebKitReference);
  assert.throws(() => assertPatchedWebKitEvidence(report, { ...historicalWebKitReference }));
  const earlier = await readEvidence('webkitgtk-research-2.json');
  assert.equal(earlier.runId, 48228339409);
  assert.notEqual(earlier.sourceRevision, report.sourceRevision);
  assert.equal(earlier.packageVersion, report.packageVersion);
  assert.equal(earlier.sourceFix, report.sourceFix);
  assert.deepEqual(earlier.observations, report.observations);
  const rows = [earlier, report].flatMap(item => item.observations.flatMap(context => context.rows));
  assert.equal(rows.reduce((sum, row) => sum + row.total, 0), 8192);
  assert.equal(rows.filter(row => row.algorithm === 'ed25519').reduce((sum, row) => sum + row.passed, 0), 4096);
  assert.ok(rows.every(row => row.total === row.passed && row.failures.length === 0));
  assert.equal(report.samples.length, 28);
  assert.equal(report.samples.flatMap(sample => sample.results).filter(row => row.browserToNodeVerified).length, 56);
  const failed = structuredClone(report);
  failed.fixedWidth.find(row => row.id === 'public-leading-zero').native = { status: 'failed', error: 'DataError' };
  assert.throws(() => assertPatchedWebKitEvidence(failed, historicalWebKitReference));
});
