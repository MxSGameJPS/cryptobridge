import { compareReports } from '../packages/reports/diff.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { evaluate } from '../packages/policy/index.js';
import { blockedOperations } from '../packages/policy/custom.js';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';
import { migrationWorklist } from '../packages/migration/evidence.js';

test('generated key parameter sets and uncertainty survive policy, CBOM and migration', () => {
  const source = [
    "import { generateKeyPairSync as generate, createPublicKey, verify, encapsulate } from 'node:crypto';",
    "verify(null, message, flag ? generate('ml-dsa-44').publicKey : createPublicKey(generate('ml-dsa-44').privateKey), signature);",
    "verify(null, message, generate('ml-dsa-65').publicKey, signature);",
    "verify(null, message, generate('ml-dsa-65').publicKey, signature);",
    "verify(null, message, flag ? generate('ml-dsa-65').publicKey : generate('ml-dsa-87').publicKey, signature);",
    "encapsulate(generate('ml-kem-512').publicKey);",
    "encapsulate(generate('ml-kem-768').publicKey);",
    "encapsulate(externalKey);"
  ].join('\n');
  const result = analyzeSource('fixture.mjs', source);
  assert.equal(result.status, 'parsed');
  const operations = evaluate(result.operations.filter(item => ['verify', 'encapsulate'].includes(item.method)));
  assert.deepEqual(operations.map(item => [item.algorithm, item.parameters?.parameterSetIdentifier, item.status]), [
    ['ML-DSA', '44', 'verify-context'],
    ['ML-DSA', '65', 'verify-context'],
    ['ML-DSA', '65', 'verify-context'],
    [null, undefined, 'unknown'],
    ['ML-KEM', '512', 'verify-context'],
    ['ML-KEM', '768', 'verify-context'],
    [null, undefined, 'unknown']
  ]);
  assert.deepEqual(blockedOperations(operations), []);
  const report = { schemaVersion: '1.1', operations, findings: [] };
  const bom = toCbom(report);
  assert.deepEqual(bom.components.map(item => item.name + ':' + item.cryptoProperties.algorithmProperties.parameterSetIdentifier).sort(),
    ['ML-DSA:44', 'ML-DSA:65', 'ML-KEM:512', 'ML-KEM:768']);
  assert.equal(new Set(bom.components.map(item => item['bom-ref'])).size, 4);
  assert.equal(bom.properties.find(item => item.name === 'cryptobridge:unresolved-operations').value, '2');
  const xml = toCbomXml(report);
  for (const size of ['44', '65', '512', '768']) assert.ok(xml.includes('<parameterSetIdentifier>' + size + '</parameterSetIdentifier>'));
  const work = migrationWorklist(report).operations;
  assert.equal(work.length, 6);
  assert.ok(work.every(item => item.approvalRequired === true));
  assert.equal(work.filter(item => item.priority === 'investigate').length, 2);
  assert.deepEqual(work.filter(item => item.parameters).map(item => item.algorithm + ':' + item.parameters.parameterSetIdentifier).sort(),
    ['ML-DSA:44', 'ML-DSA:65', 'ML-KEM:512', 'ML-KEM:768']);
  assert.equal(work.find(item => item.parameters?.parameterSetIdentifier === '65').locations.length, 2);
});

test('migration does not export unrecognized or non-static parameter evidence', () => {
  const base = { file: 'fixture.mjs', line: 1, column: 1, library: 'node:crypto', method: 'verify', purpose: 'verification', algorithm: 'ML-DSA', status: 'verify-context', confidence: 'static-call' };
  const operations = [
    { ...base, parameters: { parameterSetIdentifier: 'private-input' } },
    { ...base, parameters: { parameterSetIdentifier: 65 } },
    { ...base, parameters: { parameterSetIdentifier: '768' } },
    { ...base, confidence: 'lexical', parameters: { parameterSetIdentifier: '65' } },
    { ...base, algorithm: null, parameters: { parameterSetIdentifier: '65' } }
  ];
  const work = migrationWorklist({ operations, findings: [] }).operations;
  assert.ok(work.every(item => item.parameters === undefined));
  assert.ok(!JSON.stringify(work).includes('private-input'));
});


test('report comparison detects exact parameter transitions without treating line moves as changes', () => {
  const report = (kem, dsa, aes, rsa) => {
    const source = [
      "import * as c from 'node:crypto';",
      "c.encapsulate(c.generateKeyPairSync('ml-kem-" + kem + "').publicKey);",
      "c.verify(null, message, c.generateKeyPairSync('ml-dsa-" + dsa + "').publicKey, signature);",
      "c.createCipheriv('aes-" + aes + "-gcm', key, iv);",
      "c.generateKeyPairSync('rsa', { modulusLength: " + rsa + " });"
    ].join('\n');
    const result = analyzeSource('fixture.mjs', source);
    assert.equal(result.status, 'parsed');
    return { schemaVersion: '1.1', findings: [], operations: evaluate(result.operations.filter(item => item.method !== 'generateKeyPairSync' || item.algorithm === 'RSA')) };
  };
  const before = report('512', '44', '128', 2048);
  const after = report('1024', '87', '256', 3072);
  const changes = compareReports(before, after).operationChanges;
  assert.equal(changes.length, 8);
  assert.deepEqual(changes.filter(item => item.current === 1).map(item => item.parameters.parameterSetIdentifier ?? String(item.parameters.modulusLength)).sort(), ['1024', '256', '3072', '87']);
  assert.ok(changes.every(item => Math.abs(item.change) === 1));
  assert.deepEqual(compareReports(after, { ...after, operations: after.operations.map(item => ({ ...item, line: item.line + 10 })) }).operationChanges, []);
  const work = migrationWorklist(after).operations;
  assert.equal(work.length, 4);
  assert.deepEqual(work.map(item => item.parameters.parameterSetIdentifier ?? String(item.parameters.modulusLength)).sort(), ['1024', '256', '3072', '87']);
});

test('parameter evidence remains conservative across comparison and migration', () => {
  const base = { file: 'fixture.mjs', line: 1, column: 1, library: 'node:crypto', method: 'generateKeyPairSync', purpose: 'key-generation', algorithm: 'RSA', confidence: 'static-call' };
  const report = operation => ({ schemaVersion: '1.1', findings: [], operations: [operation] });
  for (const operation of [
    { ...base, parameters: { modulusLength: 65537 } },
    { ...base, parameters: { modulusLength: -1 } },
    { ...base, parameters: { modulusLength: '2048' } },
    { ...base, purpose: 'signature', parameters: { modulusLength: 2048 } },
    { ...base, confidence: 'lexical', parameters: { modulusLength: 2048 } },
    { ...base, algorithm: 'ML-KEM', parameters: { parameterSetIdentifier: 'private-input' } }
  ]) {
    const { parameters, ...without } = operation;
    assert.deepEqual(compareReports(report(without), report(operation)).operationChanges, []);
    assert.equal(migrationWorklist(report(operation)).operations[0].parameters, undefined);
  }
  const known = { ...base, parameters: { modulusLength: 2048 } };
  const changes = compareReports(report(base), report(known)).operationChanges;
  assert.equal(changes.length, 2);
  assert.equal(changes.find(item => item.current === 1).parameters.modulusLength, 2048);
  assert.equal(changes.find(item => item.current === 0).parameters, undefined);
});


test('report consumers distinguish allowed algorithms from operation evidence', () => {
  const operation = { file: 'fixture.mjs', line: 1, column: 1, algorithm: 'Ed25519', library: 'jose', method: 'jwtVerify', purpose: 'verification', confidence: 'static-call', status: 'review' };
  const allowed = { ...operation, algorithmRole: 'allowlist' };
  const report = operations => ({ schemaVersion: '1.1', operations, findings: [] });
  const combined = report([operation, allowed, { ...allowed, line: 3 }]);
  const work = migrationWorklist(combined).operations;
  assert.equal(work.length, 2);
  const allowlist = work.find(item => item.algorithmRole === 'allowlist');
  assert.equal(allowlist.locations.length, 2);
  assert.match(allowlist.action, /not evidence of the algorithm actually used/);
  assert.ok(work.every(item => item.approvalRequired));
  const bom = toCbom(combined);
  assert.equal(bom.components.length, 2);
  assert.equal(new Set(bom.components.map(item => item['bom-ref'])).size, 2);
  assert.equal(bom.components.find(item => item.properties.some(p => p.name === 'cryptobridge:allowlist-count')).properties.find(p => p.name === 'cryptobridge:allowlist-count').value, '2');
  const changes = compareReports(report([operation]), report([allowed])).operationChanges;
  assert.equal(changes.length, 2);
  assert.equal(changes.find(item => item.current === 1).algorithmRole, 'allowlist');
  assert.equal(changes.find(item => item.current === 0).algorithmRole, undefined);
});

test('non-static or unsupported roles do not become allowlist evidence', () => {
  const operation = { file: 'fixture.mjs', line: 1, column: 1, algorithm: 'Ed25519', library: 'jose', method: 'jwtVerify', purpose: 'verification', confidence: 'static-call' };
  const report = item => ({ schemaVersion: '1.1', operations: [item], findings: [] });
  for (const item of [
    { ...operation, algorithmRole: 'private-input' },
    { ...operation, confidence: 'lexical', algorithmRole: 'allowlist' }
  ]) {
    assert.equal(migrationWorklist(report(item)).operations[0].algorithmRole, undefined);
    assert.deepEqual(compareReports(report(operation), report(item)).operationChanges, []);
  }
});


test('imported key declarations reach policy, CBOM and contextual migration guidance without material', () => {
  const source = [
    "import { createPublicKey, createPrivateKey, encapsulate, decapsulate } from 'node:crypto';",
    "encapsulate(createPublicKey({ key: 'fixture-public-material', format: 'raw-public', asymmetricKeyType: 'ml-kem-768' }));",
    "const key = createPrivateKey({ key: 'fixture-private-material', format: 'raw-seed', asymmetricKeyType: 'ml-kem-768' });",
    "decapsulate(key, ciphertext);"
  ].join('\n');
  const result = analyzeSource('fixture.mjs', source);
  assert.equal(result.status, 'parsed');
  const report = { schemaVersion: '1.1', findings: [], operations: evaluate(result.operations) };
  assert.equal(report.operations.length, 4);
  assert.ok(report.operations.every(item => item.algorithm === 'ML-KEM' && item.parameters.parameterSetIdentifier === '768'));
  const work = migrationWorklist(report).operations;
  assert.match(work.find(item => item.purpose === 'encapsulation').action, /recipient public key/);
  assert.match(work.find(item => item.purpose === 'decapsulation').action, /private key custody/);
  assert.ok(work.every(item => item.approvalRequired));
  for (const output of [report, work, toCbom(report), toCbomXml(report)]) {
    assert.doesNotMatch(JSON.stringify(output), /fixture-(?:public|private)-material/);
  }
});


test('mixed conditional import evidence stays exact or unresolved through all report consumers', () => {
  const source = [
    "import { createPrivateKey, generateKeyPairSync, sign } from 'node:crypto';",
    "sign(null, message, flag ? createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' }) : generateKeyPairSync('ml-dsa-65').privateKey);",
    "sign(null, message, flag ? createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-87' }) : generateKeyPairSync('ml-dsa-65').privateKey);"
  ].join('\n');
  const result = analyzeSource('fixture.mjs', source);
  assert.equal(result.status, 'parsed');
  const report = { schemaVersion: '1.1', findings: [], operations: evaluate(result.operations.filter(item => item.method === 'sign')) };
  assert.deepEqual(report.operations.map(item => [item.algorithm, item.parameters?.parameterSetIdentifier]), [['ML-DSA', '65'], [null, undefined]]);
  const bom = toCbom(report);
  assert.equal(bom.components.length, 1);
  assert.equal(bom.components[0].cryptoProperties.algorithmProperties.parameterSetIdentifier, '65');
  assert.equal(bom.properties.find(item => item.name === 'cryptobridge:unresolved-operations').value, '1');
  assert.ok(toCbomXml(report).includes('<parameterSetIdentifier>65</parameterSetIdentifier>'));
  const work = migrationWorklist(report).operations;
  assert.equal(work.filter(item => item.priority === 'investigate').length, 1);
  assert.equal(work.find(item => item.algorithm === 'ML-DSA').parameters.parameterSetIdentifier, '65');
});
