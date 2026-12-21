import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { auditOutcome, validateLockfile, checkLockfileCoverage, lockfiles, isolatedNpmConfig, auditDiagnostic } from '../scripts/check-dependency-audit.js';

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

test('real npm accepts separate isolated global and user configurations', { skip: process.platform === 'win32' && !process.env.npm_execpath }, () => {
  const temp = mkdtempSync(join(tmpdir(), 'cb-npm-config-'));
  try {
    const args = isolatedNpmConfig(temp);
    assert.notEqual(args[0].split('=')[1], args[1].split('=')[1]);
    const command = process.env.npm_execpath ? process.execPath : 'npm';
    const prefix = process.env.npm_execpath ? [process.env.npm_execpath] : [];
    const run = config => spawnSync(command, [...prefix, ...config, 'config', 'get', 'registry'], { cwd: temp, encoding: 'utf8', timeout: 15000 });
    const fixed = run(args);
    assert.equal(fixed.status, 0, fixed.stderr);
    assert.equal(fixed.stdout.trim(), 'https://registry.npmjs.org/');
  } finally { rmSync(temp, { recursive: true, force: true }); }
});
test('diagnostics classify failures without returning arbitrary stderr or credentials', () => {
  assert.equal(auditDiagnostic({ stderr: 'double-loading config private path' }, 'unverified'), 'configuration-conflict');
  assert.equal(auditDiagnostic({ error: { code: 'ETIMEDOUT' } }, 'unverified'), 'timeout');
  assert.equal(auditDiagnostic({ stdout: '{"error":{"message":"sensitive"}}' }, 'unverified'), 'npm-reported-error');
  assert.equal(auditDiagnostic({ stdout: 'sensitive' }, 'unverified'), 'invalid-output');
  assert.equal(auditDiagnostic({}, 'clear'), null);
});

test('fuzz and website WebKit locks are mandatory in the reviewed ten-lockfile scope', () => {
  assert.equal(lockfiles.length, 10);
  assert.ok(lockfiles.includes('reference/website-webkit/package-lock.json'));
  assert.throws(() => checkLockfileCoverage(lockfiles.filter(path => path !== 'reference/website-webkit/package-lock.json')), /scope changed/);
  assert.ok(lockfiles.includes('reference/fuzz/package-lock.json'));
  assert.throws(() => checkLockfileCoverage(lockfiles.filter(path => path !== 'reference/fuzz/package-lock.json')), /scope changed/);
});
