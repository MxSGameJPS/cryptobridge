import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';
import { exportRegisteredCbom } from '../packages/agents/cbom-export.js';
import { validateCbomResponse } from '../packages/agents/cbom-response.js';

const source = [
  "import { webcrypto, createECDH, generateKeyPairSync, publicEncrypt, constants } from 'node:crypto';",
  ...['RSA-PSS', 'RSA-OAEP', 'RSASSA-PKCS1-v1_5'].map(name =>
    "webcrypto.subtle.generateKey({ name: '" + name + "', modulusLength: 3072, hash: 'SHA-256' }, false, usages);"),
  ...['SHA-256', 'SHA-512'].map(hash =>
    "webcrypto.subtle.deriveBits({ name: 'HKDF', hash: '" + hash + "' }, key, 256);"),
  "createECDH('secp256k1');",
  "generateKeyPairSync('dsa', { modulusLength: 1024, divisorLength: 160 });",
  "publicEncrypt({ key, padding: constants.RSA_PKCS1_PADDING }, data);"
].join('\n');
const scan = analyzeSource('private-parameter-fixture.ts', source);
assert.equal(scan.status, 'parsed');
assert.equal(scan.operations.length, 8);
const report = { schemaVersion: '1.1', operations: scan.operations, findings: [],
  coverage: { truncated: false }, scopeExclusions: [], unsupportedFiles: [],
  skipped: [], semanticSkipped: [], lexicalSkipped: [], inventory: { warnings: [] } };
const options = { includeLocations: true };
const native = toCbom(report, options);
assert.equal(native.components.length, 8);
assert.equal(new Set(native.components.map(item => item['bom-ref'])).size, 8);
assert.deepEqual(native.components.find(item => item.name === 'secp256k1').cryptoProperties.algorithmProperties, { primitive: 'key-agree', curve: 'secp256k1' });
const get = (component, name) => component.properties.find(item => item.name === 'cryptobridge:' + name)?.value;
const rsa = native.components.filter(item => item.name === 'RSA' && get(item, 'rsa-scheme'));
assert.equal(get(native.components.find(item => item.name === 'DSA'), 'dsa-divisor-length-bits'), '160');
assert.equal(get(native.components.find(item => get(item, 'rsa-padding')), 'rsa-padding'), 'RSA_PKCS1_PADDING');
assert.deepEqual(rsa.map(item => get(item, 'rsa-scheme')).sort(), ['RSA-OAEP', 'RSA-PSS', 'RSASSA-PKCS1-v1_5']);
assert.ok(rsa.every(item => get(item, 'configured-hash') === 'SHA-256' && get(item, 'rsa-modulus-length-bits') === '3072'));
assert.deepEqual(native.components.filter(item => item.name === 'HKDF').map(item => get(item, 'configured-hash')).sort(), ['SHA-256', 'SHA-512']);
assert.ok(native.components.every(item => get(item, 'occurrence-count') === '1' && item.evidence.occurrences.length === 1));
const minimized = exportRegisteredCbom({ ...report, operations: scan.operations.slice(0, 2) });
assert.equal(minimized.status, 'available');
assert.deepEqual(validateCbomResponse(minimized), minimized);
assert.equal(minimized.cbom.components.length, 2);
assert.deepEqual(minimized.cbom.components.map(item => item['bom-ref']).sort(),
  rsa.filter(item => ['RSA-OAEP', 'RSA-PSS'].includes(get(item, 'rsa-scheme'))).map(item => item['bom-ref']).sort());
assert.ok(!JSON.stringify(minimized).includes('private-parameter-fixture.ts'));
if (process.argv[2] === '--xml') process.stdout.write(toCbomXml(report, options));
else console.log(JSON.stringify(process.argv[2] === '--minimized' ? minimized.cbom : native, null, 2));
