import test from 'node:test';
import assert from 'node:assert/strict';
import { migrationWorklist } from '../packages/migration/evidence.js';

test('migration separates call evidence, unresolved values and lexical-only families', () => {
  const item = { file: 'auth.js', library: 'jsonwebtoken', method: 'sign', purpose: 'signature', algorithm: 'P-256', confidence: 'static-call', status: 'blocked' };
  const result = migrationWorklist({
    operations: [{ ...item, line: 9, column: 1 }, { ...item, line: 3, column: 1 },
      { ...item, algorithm: null, status: 'unknown', line: 12, column: 1 }],
    findings: [{ file: 'auth.js', line: 3, column: 5, algorithm: 'P-256' }, { algorithm: 'MD5' }],
    inventory: { resolved: [{ name: 'jose', location: 'node_modules/jose' }], warnings: [] },
    coverage: { truncated: false },
    skipped: [], semanticSkipped: []
  });
  const known = result.operations.find(item => item.algorithm === 'P-256');
  assert.equal(known.priority, 'policy-review');
  assert.deepEqual(known.locations.map(item => item.line), [3, 9]);
  assert.equal(known.approvalRequired, true);
  assert.equal(result.operations.find(item => item.algorithm === null).priority, 'investigate');
  assert.deepEqual(result.lexicalOnly, ['MD5']);
  assert.equal(result.dependencies[0].name, 'jose');
  assert.equal(result.incomplete, false);
});

test('missing coverage or read failures mark migration worklists incomplete', () => {
  assert.equal(migrationWorklist({}).incomplete, true);
  assert.equal(migrationWorklist({ coverage: { truncated: false }, skipped: ['auth.js'] }).incomplete, true);
});
