import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';

const propertyName = 'cryptobridge:rsa-modulus-length-bits';
function analyze(code) {
  const result = analyzeSource('fixture.js', code);
  assert.equal(result.status, 'parsed');
  return result.operations;
}

test('RSA generation retains explicitly declared literal modulus lengths', () => {
  const operations = analyze([
    "import { generateKeyPair, generateKeyPairSync } from 'node:crypto';",
    "generateKeyPairSync('rsa', { modulusLength: 2048 });",
    "generateKeyPair('rsa-pss', { 'modulusLength': 3072 }, callback);",
    "crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);",
    "generateKeyPairSync('rsa', { modulusLength: 512 });"
  ].join('\n'));
  assert.deepEqual(operations.map(item => [item.algorithm, item.parameters?.modulusLength]), [
    ['RSA', 2048], ['RSA', 3072], ['RSA', 4096], ['RSA', 512]
  ]);
  assert.ok(operations.every(item => item.purpose === 'key-generation'));
});

test('RSA modulus evidence declines ambiguous, dynamic and unsupported input', () => {
  const operations = analyze([
    "import { generateKeyPairSync, sign } from 'node:crypto';",
    "const bits = 2048;",
    "generateKeyPairSync('rsa', { modulusLength: bits });",
    "generateKeyPairSync('rsa', { modulusLength: 2048, ...options });",
    "generateKeyPairSync('rsa', { modulusLength: 2048, modulusLength: 4096 });",
    "generateKeyPairSync('rsa', { ['modulusLength']: 2048 });",
    "generateKeyPairSync('rsa', { modulusLength: 0 });",
    "generateKeyPairSync('rsa', { modulusLength: 2048.5 });",
    "generateKeyPairSync('rsa', { modulusLength: 65537 });",
    "generateKeyPairSync('rsa', { modulusLength: '2048' });",
    "generateKeyPairSync('rsa', { get modulusLength() { return 2048; } });",
    "generateKeyPairSync('ed25519', { modulusLength: 2048 });",
    "sign('RSA-SHA256', data, { key, modulusLength: 2048 });",
    "crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, ...options }, true, ['encrypt']);",
    "function local(generateKeyPairSync) { generateKeyPairSync('rsa', { modulusLength: 2048 }); }"
  ].join('\n'));
  assert.equal(operations.length, 12);
  assert.ok(operations.every(item => item.parameters?.modulusLength === undefined));
});

test('CBOM distinguishes configured RSA lengths without asserting key assets or security strength', () => {
  const operations = analyze([
    "import { generateKeyPairSync } from 'node:crypto';",
    "generateKeyPairSync('rsa', { modulusLength: 2048 });",
    "generateKeyPairSync('rsa', { modulusLength: 3072 });",
    "generateKeyPairSync('rsa', { modulusLength: 2048 });",
    "generateKeyPairSync('rsa', options);"
  ].join('\n'));
  const report = { schemaVersion: '1.1', operations };
  const bom = toCbom(report);
  assert.equal(bom.components.length, 3);
  assert.equal(new Set(bom.components.map(item => item['bom-ref'])).size, 3);
  const sizes = bom.components.map(item => item.properties.find(p => p.name === propertyName)?.value);
  assert.deepEqual(sizes.filter(Boolean).sort(), ['2048', '3072']);
  assert.equal(sizes.filter(item => item === undefined).length, 1);
  assert.ok(bom.components.every(item => item.cryptoProperties.assetType === 'algorithm'));
  const xml = toCbomXml(report);
  for (const bits of ['2048', '3072']) assert.ok(xml.includes('<property name="' + propertyName + '">' + bits + '</property>'));
  const invalid = toCbom({ schemaVersion: '1.1', operations: [
    { ...operations[0], parameters: { modulusLength: -1 } },
    { ...operations[0], purpose: 'signature' },
    { ...operations[0], algorithm: 'Ed25519' }
  ] });
  assert.ok(invalid.components.every(item => !item.properties.some(p => p.name === propertyName)));
});
