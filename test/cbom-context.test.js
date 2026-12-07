import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';

test('review CB-11 distinguishes cipher sizes, PQ parameter sets and unknown values', () => {
  const source = [
    "import * as c from 'node:crypto';",
    "c.createCipheriv('aes-128-gcm', k, iv);",
    "c.createCipheriv('aes-256-gcm', k, iv);",
    "c.generateKeyPairSync('ml-kem-768');",
    "c.generateKeyPairSync('ml-kem-1024');",
    "c.generateKeyPairSync('ml-dsa-65');",
    "c.createCipheriv(process.env.ALG, k, iv);"
  ].join('\n');
  const { operations } = analyzeSource('src/a.mjs', source);
  assert.deepEqual(operations.map(item => item.parameters?.parameterSetIdentifier), ['128', '256', '768', '1024', '65', undefined]);
  const bom = toCbom({ schemaVersion: '1.1', operations });
  assert.equal(bom.components.length, 5);
  assert.equal(new Set(bom.components.map(item => item['bom-ref'])).size, 5);
  assert.deepEqual(bom.components.filter(item => item.name === 'AES-GCM').map(item => item.cryptoProperties.algorithmProperties),
    [{ primitive: 'ae', parameterSetIdentifier: '128', mode: 'gcm' }, { primitive: 'ae', parameterSetIdentifier: '256', mode: 'gcm' }]);
  assert.equal(bom.properties.find(item => item.name === 'cryptobridge:unresolved-operations').value, '1');
  assert.deepEqual(JSON.parse(bom.properties.find(item => item.name === 'cryptobridge:unresolved-by-purpose').value), { encryption: 1 });
  assert.ok(!JSON.stringify(bom).includes('process.env'));
});

test('review CB-11 describes curves and RSA only with supported purpose evidence', () => {
  const operations = [
    ['RSA', 'signature'], ['RSA', 'encryption'], ['RSA', 'key-generation'],
    ['P-256', 'signature'], ['P-256', 'key-agreement'], ['P-256', 'key-generation']
  ].map(([algorithm, purpose]) => ({ file: 'a.js', algorithm, purpose, confidence: 'static-call' }));
  const bom = toCbom({ schemaVersion: '1.1', operations });
  const find = (name, purpose) => bom.components.find(item => item.name === name &&
    item.properties.some(p => p.name === 'cryptobridge:purpose' && p.value === purpose)).cryptoProperties.algorithmProperties;
  assert.deepEqual(find('RSA', 'signature'), { primitive: 'signature' });
  assert.deepEqual(find('RSA', 'encryption'), { primitive: 'pke' });
  assert.equal(find('RSA', 'key-generation'), undefined);
  assert.deepEqual(find('P-256', 'key-agreement'), { primitive: 'key-agree', curve: 'secp256r1' });
  assert.deepEqual(find('P-256', 'key-generation'), { curve: 'secp256r1' });
});

test('review CB-11 opts in to relative locations and document identity without exporting raw paths by default', () => {
  const operations = ['src/private.js', '/home/private.js', '../outside.js', 'C:\\private.js'].map(file =>
    ({ file, line: 4, algorithm: 'ML-KEM', confidence: 'static-call', parameters: { parameterSetIdentifier: 'secret-value' } }));
  const report = { schemaVersion: '1.1', policyVersion: 'fixture', scannerVersion: '0.1.0', operations };
  const plain = toCbom(report);
  assert.deepEqual(toCbom(report), plain);
  assert.ok(!JSON.stringify(plain).includes('private.js'));
  assert.ok(!JSON.stringify(plain).includes('secret-value'));
  const options = { includeLocations: true, serialNumber: 'urn:uuid:01343282-efec-4e9b-8dd4-8febf3484f31', timestamp: '2026-01-01T00:00:00.000Z' };
  const bom = toCbom(report, options);
  assert.deepEqual(bom.components[0].evidence.occurrences, [{ location: 'src/private.js', line: 4 }]);
  assert.equal(bom.serialNumber, options.serialNumber);
  assert.equal(bom.metadata.timestamp, options.timestamp);
  assert.equal(bom.metadata.tools.components[0].name, 'CryptoBridge');
  assert.match(toCbomXml(report, options), /<location>src\/private\.js<\/location>/);
  assert.doesNotMatch(toCbomXml(report, options), /outside\.js|home\/private|secret-value/);
  assert.throws(() => toCbom(report, { timestamp: 'invalid' }), /timestamp/);
  assert.throws(() => toCbom(report, { serialNumber: 'invalid' }), /serial number/);
});
