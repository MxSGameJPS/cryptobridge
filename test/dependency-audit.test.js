import { test } from 'node:test';
import assert from 'node:assert/strict';
import { auditOutcome, validateLockfile, checkLockfileCoverage, lockfiles } from '../scripts/check-dependency-audit.js';

const result = (vulnerabilities = {}, totals = {}, status = 0) => ({ status, stdout: JSON.stringify({ auditReportVersion: 2, vulnerabilities, metadata: { vulnerabilities: { info: 0, low: 0, moderate: 0, high: 0, critical: 0, total: 0, ...totals } } }) });
test('accepts only a complete clean audit', () => {
  assert.equal(auditOutcome(result()), 'clear');
  assert.equal(auditOutcome(result({}, {}, 1)), 'unverified');
});
test('blocks every reported severity, including low', () => {
  for (const severity of ['info', 'low', 'moderate', 'high', 'critical']) assert.equal(auditOutcome(result({ fixture: { severity } }, { [severity]: 1, total: 1 }, 1)), 'blocked');
});
test('rejects failed, malformed, inconsistent and interrupted audit results', () => {
  for (const value of [{ status: 0, stdout: '{}' }, { status: 0, stdout: 'invalid' }, result({}, { high: 1, total: 1 }), { ...result(), signal: 'SIGTERM' }, { ...result(), error: new Error('timeout') }, { ...result(), status: 2 }]) assert.equal(auditOutcome(value), 'unverified');
});
test('restricts dependency sources to the public npm registry', () => {
  const lock = resolved => ({ lockfileVersion: 3, packages: { '': {}, 'node_modules/fixture': { resolved, integrity: 'sha512-fixture' } } });
  assert.doesNotThrow(() => validateLockfile(lock('https://registry.npmjs.org/fixture/-/fixture-1.0.0.tgz')));
  for (const source of ['https://example.invalid/file', 'https://registry.npmjs.org.example.invalid/file', 'https://user:pass@registry.npmjs.org/file', 'file:./fixture', 'https://registry.npmjs.org/file?secret=fixture']) assert.throws(() => validateLockfile(lock(source)));
  assert.throws(() => validateLockfile({ lockfileVersion: 2, packages: {} }));
});
test('requires explicit review when active lockfile coverage changes', () => {
  assert.doesNotThrow(() => checkLockfileCoverage([...lockfiles, 'reviews/historical/package-lock.json']));
  assert.throws(() => checkLockfileCoverage(lockfiles.slice(1)));
  assert.throws(() => checkLockfileCoverage([...lockfiles, 'other/package-lock.json']));
});
