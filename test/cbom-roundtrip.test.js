import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toCbom } from '../packages/reports/cbom.js';
import { assertCbomRoundtrip } from '../scripts/cbom-roundtrip.js';

function fixture() {
  return toCbom({
    schemaVersion: '1.1',
    operations: ['ML-KEM', 'ML-DSA', 'ML-DSA', null].map(algorithm => ({
      file: 'fixture.js', algorithm, confidence: 'static-call'
    })),
    coverage: { truncated: false }, skipped: [], semanticSkipped: [], inventory: { warnings: [] }
  });
}

test('CBOM round-trip comparison ignores ordering but retains evidence', () => {
  const original = fixture();
  const converted = structuredClone(original);
  converted.components.reverse();
  converted.properties.reverse();
  for (const component of converted.components) component.properties.reverse();
  assert.deepEqual(assertCbomRoundtrip(original, converted), {
    components: 2, componentProperties: 6, documentProperties: 3
  });
});

test('CBOM round-trip comparison detects lost assets, metadata and references', () => {
  const original = fixture();
  for (const change of [
    bom => bom.components.pop(),
    bom => delete bom.components[0].cryptoProperties,
    bom => bom.components[0].properties.pop(),
    bom => bom.components[0]['bom-ref'] = 'other',
    bom => bom.properties.pop(),
    bom => bom.specVersion = '1.7'
  ]) {
    const converted = structuredClone(original);
    change(converted);
    assert.throws(() => assertCbomRoundtrip(original, converted));
  }
});
