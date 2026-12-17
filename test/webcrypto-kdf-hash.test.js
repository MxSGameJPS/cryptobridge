import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { staticParameterEvidence } from '../packages/core/parameter-evidence.js';
import { evaluate } from '../packages/policy/index.js';
import { parsePolicySource } from '../packages/policy/custom.js';
import { summarizePolicyCheck } from '../packages/agents/policy-check.js';
import { exportRegisteredCbom } from '../packages/agents/cbom-export.js';
import { validateCbomResponse } from '../packages/agents/cbom-response.js';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';
import { summarizeReportComparison } from '../packages/agents/comparison.js';
import { prepareMigrationReview, verifyMigrationReview } from '../packages/migration/snapshot.js';
import { compareReports } from '../packages/reports/diff.js';
import { migrationWorklist } from '../packages/migration/evidence.js';

const scan = lines => analyzeSource('app.ts', "import { webcrypto } from 'node:crypto';\n" + lines.join('\n')).operations;
const report = operations => ({ schemaVersion: '1.1', operations, findings: [] });
const policy = parsePolicySource(JSON.stringify({ version: 'kdf-test', statuses: {},
  rules: [{ algorithm: 'SHA-1', purpose: 'key-derivation', status: 'blocked' }] }));

test('Web Crypto derives configured hash evidence from the KDF argument only', () => {
  const items = scan([
    "webcrypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-1', salt, iterations: 100000 }, key, 256);",
    "webcrypto.subtle.deriveKey(({ name: 'HKDF', hash: { name: 'sha-256' }, salt, info } as const), key, { name: 'HMAC', hash: 'SHA-512' }, false, usages);",
    "webcrypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-384' }, key, 256);"
  ]);
  assert.deepEqual(items.map(item => [item.algorithm, item.purpose, item.parameters?.configuredHash]), [
    ['PBKDF2', 'key-derivation', 'SHA-1'], ['HKDF', 'key-derivation', 'SHA-256'], ['HKDF', 'key-derivation', 'SHA-384']
  ]);
  assert.ok(items.every(item => Number.isSafeInteger(item.algorithmColumn)));
  const assessed = evaluate(items, policy);
  assert.deepEqual(assessed.map(item => item.status), ['blocked', 'verify-context', 'verify-context']);
  assert.equal(assessed[0].configuredHashAssessment.policyContext, 'key-derivation');
  assert.equal(summarizePolicyCheck(report(items), policy).counts.blocked, 1);
  assert.equal(migrationWorklist(report(assessed)).operations.find(item => item.algorithm === 'PBKDF2').priority, 'policy-review');
});

test('Web Crypto KDF hash evidence rejects indirect or unrelated parameters', () => {
  const items = scan([
    "const digest = 'SHA-256';",
    "webcrypto.subtle.deriveBits({ name: 'HKDF', hash: digest }, key, 256);",
    "webcrypto.subtle.deriveBits({ name: 'HKDF', hash: { name: 'SHA-256', ...other } }, key, 256);",
    "webcrypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-1', hash: 'SHA-256' }, key, 256);",
    "webcrypto.subtle.deriveBits({ name: 'HKDF', hash: 'MD5' }, key, 256);",
    "webcrypto.subtle.deriveKey('HKDF', key, { name: 'HMAC', hash: 'SHA-256' }, false, usages);",
    "webcrypto.subtle.importKey('raw', bytes, { name: 'PBKDF2', hash: 'SHA-256' }, false, usages);",
    "webcrypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256' }, ...args);"
  ]);
  assert.equal(items.length, 7);
  assert.ok(items.every(item => item.parameters?.configuredHash === undefined));
});

test('KDF configured hash identity survives CBOM and minimized MCP validation', () => {
  const items = scan([
    "webcrypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256' }, key, 256);",
    "webcrypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-512' }, key, target, false, usages);"
  ]);
  const bom = toCbom(report(items));
  assert.equal(bom.components.length, 2);
  assert.equal(new Set(bom.components.map(item => item['bom-ref'])).size, 2);
  assert.equal(compareReports(report([items[0]]), report([{ ...items[0], parameters: items[1].parameters }])).operationChanges.length, 2);
  const minimized = exportRegisteredCbom(report(items));
  assert.equal(minimized.status, 'available');
  assert.deepEqual(validateCbomResponse(minimized), minimized);
  assert.ok(!JSON.stringify(minimized).includes('app.ts'));
  for (const item of [
    { ...items[0], method: 'importKey', purpose: 'key-import' },
    { ...items[0], library: 'node:crypto' }, { ...items[0], algorithm: 'scrypt' },
    { ...items[0], algorithmRole: 'allowlist' }
  ]) assert.equal(staticParameterEvidence(item), undefined);
});

test('A KDF hash-only transition survives XML, minimized comparison and migration binding', () => {
  const source = hash => scan([
    "webcrypto.subtle.deriveBits({ name: 'PBKDF2', hash: '" + hash + "', salt, iterations: 100000 }, key, 256);"
  ]);
  const before = report(evaluate(source('SHA-1'), policy));
  const after = report(evaluate(source('SHA-256'), policy));
  assert.equal(before.operations[0].status, 'blocked');
  assert.notEqual(after.operations[0].status, 'blocked');
  const property = 'cryptobridge:configured-hash';
  for (const [value, hash] of [[before, 'SHA-1'], [after, 'SHA-256']]) {
    assert.ok(toCbomXml(value).includes('<property name="' + property + '">' + hash + '</property>'));
    assert.equal(migrationWorklist(value).operations[0].parameters.configuredHash, hash);
  }
  const summary = summarizeReportComparison(before, after);
  assert.equal(summary.status, 'available');
  assert.deepEqual(summary.operations, { changedGroups: 2, addedOccurrences: 1, removedOccurrences: 1 });
  assert.equal(summary.executionAuthorized, false);
  for (const marker of ['app.ts', 'SHA-1', 'SHA-256']) assert.ok(!JSON.stringify(summary).includes(marker));
  const original = prepareMigrationReview(before);
  const changed = prepareMigrationReview(after);
  assert.equal(verifyMigrationReview(before, original.worklist, original.snapshot), true);
  assert.equal(verifyMigrationReview(after, original.worklist, original.snapshot), false);
  assert.notEqual(original.snapshot.evidenceSha256, changed.snapshot.evidenceSha256);
  assert.notEqual(original.snapshot.worklistSha256, changed.snapshot.worklistSha256);
  assert.equal(changed.snapshot.executionAuthorized, false);
});

test('Minimized KDF CBOM rejects altered configured-hash evidence without a matching identity', () => {
  const items = scan(["webcrypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256' }, key, 256);"]);
  const original = exportRegisteredCbom(report(items));
  assert.equal(original.status, 'available');
  assert.deepEqual(validateCbomResponse(original), original);
  const property = 'cryptobridge:configured-hash';
  for (const hash of ['SHA-512', 'MD5', 'sha-256']) {
    const changed = structuredClone(original);
    changed.cbom.components[0].properties.find(item => item.name === property).value = hash;
    assert.equal(validateCbomResponse(changed).status, 'unavailable');
  }
  const omitted = structuredClone(original);
  omitted.cbom.components[0].properties = omitted.cbom.components[0].properties.filter(item => item.name !== property);
  assert.equal(validateCbomResponse(omitted).status, 'unavailable');
});
