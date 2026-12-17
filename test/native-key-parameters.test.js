import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';
import { compareReports } from '../packages/reports/diff.js';
import { migrationWorklist } from '../packages/migration/evidence.js';
import { exportRegisteredCbom } from '../packages/agents/cbom-export.js';
import { validateCbomResponse } from '../packages/agents/cbom-response.js';

function scan(code) {
  const result = analyzeSource('private-fixture.mjs', "import * as c from 'node:crypto'; import { constants as k } from 'node:crypto';\n" + code);
  assert.equal(result.status, 'parsed');
  return result.operations;
}
const report = operations => ({ schemaVersion: '1.1', operations, findings: [], coverage: { truncated: false },
  scopeExclusions: [], unsupportedFiles: [], skipped: [], semanticSkipped: [], lexicalSkipped: [], inventory: { warnings: [] } });

test('N-10 RSA explicit native padding distinguishes configuration without guessing a key', () => {
  const result = scan([
    "c.publicEncrypt({key, padding:c.constants.RSA_PKCS1_PADDING}, data);",
    "c.privateDecrypt({key, padding:k.RSA_PKCS1_OAEP_PADDING}, data);",
    "c.publicEncrypt({key, padding:k.RSA_NO_PADDING}, data);",
    "c.publicEncrypt({key, padding:1}, data);",
    "c.publicEncrypt({key, padding:fake.RSA_PKCS1_PADDING}, data);",
    "c.publicEncrypt({key, padding:k.RSA_PKCS1_PADDING, ...options}, data);",
    "c.publicEncrypt({key, padding:k.RSA_PKCS1_PSS_PADDING}, data);",
    "c.publicEncrypt(key, data);"
  ].join('\n'));
  assert.deepEqual(result.map(item => item.algorithm), ['RSA','RSA','RSA',null,null,null,null,null]);
  assert.deepEqual(result.slice(0,3).map(item => item.parameters.rsaPadding),
    ['RSA_PKCS1_PADDING','RSA_PKCS1_OAEP_PADDING','RSA_NO_PADDING']);
  const before = report([result[0]]);
  const after = report([{...result[0], parameters: {rsaPadding:'RSA_PKCS1_OAEP_PADDING'}}]);
  assert.equal(compareReports(before, after).operationChanges.length, 2);
  assert.equal(migrationWorklist(before).operations[0].parameters.rsaPadding, 'RSA_PKCS1_PADDING');
  assert.notEqual(toCbom(before).components[0]['bom-ref'], toCbom(after).components[0]['bom-ref']);
  assert.match(toCbomXml(before), /cryptobridge:rsa-padding/);
  assert.equal(exportRegisteredCbom(before).status, 'available');
  assert.deepEqual(validateCbomResponse(exportRegisteredCbom(before)), exportRegisteredCbom(before));
});

test('N-10 DSA literal parameters remain distinct in report consumers', () => {
  const result = scan([
    "c.generateKeyPairSync('dsa', { modulusLength: 1024, divisorLength: 160 });",
    "c.generateKeyPair('dsa', { modulusLength: 2048, divisorLength: 256 }, callback);",
    "c.generateKeyPairSync('dsa', { modulusLength: 1024 });",
    "c.generateKeyPairSync('dsa', { modulusLength: bits, divisorLength: 0 });",
    "c.generateKeyPairSync('dsa', { modulusLength: 1024, ...dynamic });",
    "c.generateKeyPairSync('dsa', { modulusLength: 1024, modulusLength: 2048 });",
    "c.generateKeyPairSync('rsa', { modulusLength: 2048, divisorLength: 160 });"
  ].join('\n'));
  assert.deepEqual(result.map(item => item.parameters), [
    {modulusLength:1024, divisorLength:160}, {modulusLength:2048, divisorLength:256},
    {modulusLength:1024}, undefined, undefined, undefined, {modulusLength:2048}
  ]);
  const selected = report(result.slice(0,3));
  const bom = toCbom(selected);
  assert.equal(bom.components.length, 3);
  assert.equal(new Set(bom.components.map(item => item['bom-ref'])).size, 3);
  assert.ok(bom.components.every(item => item.properties.some(p => p.name === 'cryptobridge:dsa-modulus-length-bits')));
  assert.match(toCbomXml(selected), /cryptobridge:dsa-divisor-length-bits/);
  const first = report([result[0]]);
  assert.deepEqual(migrationWorklist(first).operations[0].parameters, result[0].parameters);
  assert.equal(compareReports(first, report([result[2]])).operationChanges.length, 2);
  const minimized = exportRegisteredCbom(first);
  assert.equal(minimized.status, 'available');
  assert.deepEqual(validateCbomResponse(minimized), minimized);
  assert.doesNotMatch(JSON.stringify(minimized), /private-fixture/);
  const forged = report([{...result[0], library:'webcrypto', parameters:{modulusLength:1024,divisorLength:160}}]);
  assert.ok(!toCbom(forged).components[0].properties.some(p => p.name.includes('length-bits')));
});
