import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classifyFixedWidth } from '../reference/browser/outcomes.js';

const passed = { status: 'passed' };
const nativeFailure = { status: 'failed', stage: 'import', error: 'DataError' };
const row = { id: 'public-leading-zero', native: nativeFailure, bridge: passed,
  alternateFormats: { raw: passed, jwk: passed } };

test('only the exact known native WebKit failure is recorded as a limitation', () => {
  assert.deepEqual(classifyFixedWidth('webkit', '26.0', [row]), {
    failures: [], nativeLimitations: [{ id: row.id, ...nativeFailure }]
  });
  for (const [engine, version, observed] of [
    ['webkit', '26.1', row], ['firefox', '26.0', row],
    ['webkit', '26.0', { ...row, id: 'control' }],
    ['webkit', '26.0', { ...row, native: { ...nativeFailure, stage: 'verify' } }],
    ['webkit', '26.0', { ...row, native: { ...nativeFailure, error: 'OperationError' } }]
  ]) assert.deepEqual(classifyFixedWidth(engine, version, [observed]).failures, [observed]);
  assert.deepEqual(classifyFixedWidth('webkit', '26.0', [{ ...row, native: passed }]), {
    failures: [], nativeLimitations: []
  });
});

test('a known native limitation never excuses a Bridge or alternate-format failure', () => {
  for (const observed of [
    { ...row, bridge: nativeFailure },
    { ...row, alternateFormats: { raw: nativeFailure, jwk: passed } },
    { ...row, alternateFormats: { raw: passed, jwk: nativeFailure } },
    { ...row, alternateFormats: undefined }
  ]) assert.deepEqual(classifyFixedWidth('webkit', '26.0', [observed]).failures, [observed]);
});
