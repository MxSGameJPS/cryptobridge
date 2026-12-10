import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { staticParameterEvidence } from '../packages/core/parameter-evidence.js';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';
import { compareReports } from '../packages/reports/diff.js';
import { migrationWorklist } from '../packages/migration/evidence.js';
import { exportRegisteredCbom } from '../packages/agents/cbom-export.js';
import { validateCbomResponse } from '../packages/agents/cbom-response.js';

function operations(lines) {
  const result = analyzeSource('fixture.ts', "import { webcrypto } from 'node:crypto';\n" + lines.join('\n'));
  assert.equal(result.status, 'parsed');
  return result.operations;
}

const report = items => ({ schemaVersion: '1.1', operations: items, findings: [] });
const property = 'cryptobridge:configured-hash';

test('Web Crypto configured hashes remain parameters of their key operation', () => {
  const items = operations([
    "webcrypto.subtle.generateKey({ name: 'RSA-PSS', modulusLength: 3072, hash: 'SHA-256' }, false, usages);",
    "webcrypto.subtle.generateKey(({ name: 'HMAC', hash: { name: 'sha-384' } } as const), false, usages);",
    "webcrypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-512' }, false, usages);",
    "webcrypto.subtle.unwrapKey('raw', bytes, wrapping, { name: 'AES-KW' }, { name: 'HMAC', hash: 'SHA-1' }, false, usages);"
  ]);
  assert.deepEqual(items.map(item => [item.algorithm, item.purpose, item.parameters?.configuredHash]), [
    ['RSA', 'key-generation', 'SHA-256'], ['HMAC', 'key-generation', 'SHA-384'],
    ['HMAC', 'key-import', 'SHA-512'], ['AES-KW', 'key-unwrap', undefined], ['HMAC', 'key-import', 'SHA-1']
  ]);
  assert.deepEqual(items[0].parameters, { modulusLength: 3072, configuredHash: 'SHA-256', rsaScheme: 'RSA-PSS' });
  assert.deepEqual(staticParameterEvidence(items[0]), items[0].parameters);
});

test('Web Crypto configured hashes reject ambiguous and indirect names', () => {
  const items = operations([
    "const digest = 'SHA-256';",
    "webcrypto.subtle.generateKey({ name: 'HMAC', hash: digest }, false, usages);",
    "webcrypto.subtle.generateKey({ name: 'HMAC', hash: { name: 'SHA-256', ...options } }, false, usages);",
    "webcrypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256', hash: 'SHA-512' }, false, usages);",
    "webcrypto.subtle.generateKey({ name: 'HMAC', hash: 'MD5' }, false, usages);",
    "webcrypto.subtle.generateKey({ name: 'AES-GCM', hash: 'SHA-256' }, false, usages);",
    "webcrypto.subtle.sign({ name: 'RSA-PSS', hash: 'SHA-256' }, key, data);",
    "webcrypto.subtle.wrapKey('raw', key, wrapping, { name: 'RSA-OAEP', hash: 'SHA-256' });",
    "webcrypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, ...args);"
  ]);
  assert.equal(items.length, 8);
  assert.ok(items.every(item => item.parameters?.configuredHash === undefined));
});

test('Configured hash identity propagates through CBOM, migration, comparison and minimized MCP export', () => {
  const [first, second] = operations([
    "webcrypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, usages);",
    "webcrypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-512' }, false, usages);"
  ]);
  const combined = report([first, second]);
  const bom = toCbom(combined);
  assert.equal(bom.components.length, 2);
  assert.equal(new Set(bom.components.map(item => item['bom-ref'])).size, 2);
  assert.deepEqual(bom.components.map(item => item.properties.find(p => p.name === property)?.value).sort(), ['SHA-256', 'SHA-512']);
  assert.ok(toCbomXml(combined).includes('<property name="' + property + '">SHA-256</property>'));
  assert.equal(migrationWorklist(combined).operations.length, 2);
  assert.equal(compareReports(report([first]), report([second])).operationChanges.length, 2);
  const minimized = exportRegisteredCbom(combined);
  assert.equal(minimized.status, 'available');
  assert.deepEqual(validateCbomResponse(minimized), minimized);
  assert.ok(!JSON.stringify(minimized).includes('fixture.ts'));
  for (const item of [
    { ...first, method: 'sign' }, { ...first, library: 'node:crypto' },
    { ...first, algorithm: 'AES-GCM' }, { ...first, algorithmRole: 'allowlist' },
    { ...first, parameters: { configuredHash: 'MD5' } }
  ]) {
    assert.equal(staticParameterEvidence(item), undefined);
    assert.ok(toCbom(report([item])).components.every(component => !component.properties.some(p => p.name === property)));
  }
});

test('RSA scheme-only changes survive native and minimized report consumers', () => {
  const items = operations(['RSA-PSS', 'RSA-OAEP', 'RSASSA-PKCS1-v1_5'].map(name =>
    "webcrypto.subtle.generateKey({ name: '" + name + "', modulusLength: 3072, hash: 'SHA-256' }, false, usages);"));
  assert.deepEqual(items.map(item => item.parameters.rsaScheme), ['RSA-PSS', 'RSA-OAEP', 'RSASSA-PKCS1-v1_5']);
  assert.ok(items.every(item => item.algorithm === 'RSA' && item.parameters.configuredHash === 'SHA-256'));
  const combined = report(items);
  const bom = toCbom(combined);
  assert.equal(new Set(bom.components.map(item => item['bom-ref'])).size, 3);
  for (const name of ['RSA-PSS', 'RSA-OAEP', 'RSASSA-PKCS1-v1_5']) {
    assert.ok(toCbomXml(combined).includes('<property name="cryptobridge:rsa-scheme">' + name + '</property>'));
  }
  assert.equal(migrationWorklist(combined).operations.length, 3);
  assert.equal(compareReports(report([items[0]]), report([items[1]])).operationChanges.length, 2);
  const minimized = exportRegisteredCbom(report(items.slice(0, 2)));
  assert.equal(minimized.status, 'available');
  assert.deepEqual(validateCbomResponse(minimized), minimized);
  const altered = structuredClone(minimized);
  altered.cbom.components[0].properties.find(p => p.name === 'cryptobridge:rsa-scheme').value = 'invalid';
  assert.equal(validateCbomResponse(altered).status, 'unavailable');
});

test('RSA scheme evidence remains bounded to supported configured key operations', () => {
  const items = operations([
    "webcrypto.subtle.importKey('spki', bytes, { name: 'rsa-pss', hash: 'SHA-256' }, false, usages);",
    "webcrypto.subtle.unwrapKey('spki', bytes, wrapping, { name: 'RSA-OAEP' }, { name: 'RSA-PSS', hash: 'SHA-256' }, false, usages);",
    "webcrypto.subtle.generateKey({ name: 'RSA-PSS', hash: digest }, false, usages);",
    "webcrypto.subtle.generateKey({ name: 'RSA-PSS', hash: 'SHA-256', ...other }, false, usages);",
    "webcrypto.subtle.sign({ name: 'RSA-PSS', hash: 'SHA-256' }, key, data);"
  ]);
  assert.deepEqual(items.map(item => item.parameters?.rsaScheme), ['RSA-PSS', undefined, 'RSA-PSS', undefined, undefined, undefined]);
  const first = items[0];
  for (const invalid of [
    { ...first, library: 'node:crypto' },
    { ...first, algorithm: 'HMAC' },
    { ...first, purpose: 'signature' },
    { ...first, algorithmRole: 'allowlist' },
    { ...first, parameters: { rsaScheme: 'RSA-PSS' } },
    { ...first, parameters: { ...first.parameters, rsaScheme: 'invalid' } }
  ]) assert.equal(staticParameterEvidence(invalid)?.rsaScheme, undefined);
});
