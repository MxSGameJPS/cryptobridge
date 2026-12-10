import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { toCbom } from '../packages/reports/cbom.js';
import { assertCbomRoundtrip, diagnosePinnedXmlConversion, diagnosePinnedJsonConversion } from '../scripts/cbom-roundtrip.js';

function fixture() {
  return toCbom({
    schemaVersion: '1.1',
    operations: ['ML-KEM', 'ML-DSA', 'ML-DSA', null].map(algorithm => ({
      file: 'fixture.js', algorithm, confidence: 'static-call'
    })),
    coverage: { truncated: false }, skipped: [], semanticSkipped: [], inventory: { warnings: [] }
  });
}

test('CBOM round-trip comparison ignores ordering but retains evidence', () => {
  const original = fixture();
  const converted = structuredClone(original);
  converted.components.reverse();
  converted.properties.reverse();
  for (const component of converted.components) component.properties.reverse();
  assert.deepEqual(assertCbomRoundtrip(original, converted), {
    components: 2, componentProperties: 6, documentProperties: 4
  });
});

test('CBOM round-trip comparison detects lost assets, metadata and references', () => {
  const original = fixture();
  for (const change of [
    bom => bom.components.pop(),
    bom => delete bom.components[0].cryptoProperties,
    bom => bom.components[0].properties.pop(),
    bom => bom.components[0]['bom-ref'] = 'other',
    bom => bom.properties.pop(),
    bom => { delete bom.metadata; },
    bom => { bom.components.push(structuredClone(bom.components[0])); },
    bom => { bom.components[0].cryptoProperties.algorithmProperties = { primitive: 'hash' }; },
    bom => bom.specVersion = '1.7'
  ]) {
    const converted = structuredClone(original);
    change(converted);
    assert.throws(() => assertCbomRoundtrip(original, converted));
  }
});

test('external CBOM fixture includes grouped candidates, uncertainty and location coverage', () => {
  const path = fileURLToPath(new URL('../scripts/cbom-fixture.js', import.meta.url));
  const original = JSON.parse(execFileSync(process.execPath, [path], { encoding: 'utf8' }));
  const xml = execFileSync(process.execPath, [path, '--xml'], { encoding: 'utf8' });
  const properties = Object.fromEntries(original.properties.map(({ name, value }) => [name, value]));
  const groups = JSON.parse(properties['cryptobridge:candidate-groups']);
  assert.equal(original.components.length, 22);
  const resolved = original.components.find(item => item.name === 'SHA-256');
  const locationCoverage = resolved.properties.find(item => item.name === 'cryptobridge:location-coverage');
  assert.deepEqual(JSON.parse(locationCoverage.value), { withLine: 2, fileOnly: 1, omitted: 1 });
  const lost = structuredClone(original);
  const lostComponent = lost.components.find(item => item.name === 'SHA-256');
  lostComponent.properties = lostComponent.properties.filter(item => item.name !== 'cryptobridge:location-coverage');
  assert.throws(() => assertCbomRoundtrip(original, lost), /CBOM semantic content changed/);
  assert.equal(properties['cryptobridge:unresolved-operations'], '7');
  assert.equal(properties['cryptobridge:partial-alternative-operations'], '5');
  assert.deepEqual(JSON.parse(properties['cryptobridge:possible-algorithm-counts']),
    { Ed25519: 5, 'ML-DSA': 5, 'ML-KEM': 1 });
  assert.equal(groups.length, 3);
  assert.deepEqual(groups.find(group => group.purpose === 'signature'), {
    purpose: 'signature', role: 'operation', possibleAlgorithms: ['Ed25519', 'ML-DSA'],
    incomplete: true, count: 4, locationCoverage: { withLine: 2, fileOnly: 1, omitted: 1 },
    occurrences: [{ location: 'src/a&b.js' }, { location: 'src/a&b.js', line: 9 }]
  });
  assert.ok(groups.some(group => group.role === 'allowlist' && !group.incomplete));
  assert.ok(groups.some(group => group.purpose === 'encapsulation'));
  assert.ok(xml.includes('src/a&amp;b.js'));
  assert.ok(!xml.includes('private.js'));
  assert.ok(!JSON.stringify(original).includes('private.js'));
  for (const change of [
    groups => groups.pop(),
    groups => { groups[0].incomplete = !groups[0].incomplete; },
    groups => { groups[0].role = 'unknown'; },
    groups => { groups[0].locationCoverage.omitted++; },
    groups => { delete groups[0].occurrences; }
  ]) {
    const converted = structuredClone(original);
    const property = converted.properties.find(item => item.name === 'cryptobridge:candidate-groups');
    const changed = JSON.parse(property.value);
    change(changed);
    property.value = JSON.stringify(changed);
    assert.throws(() => assertCbomRoundtrip(original, converted), /CBOM semantic content changed/);
  }
});

test('pinned XML converter diagnostic recognizes only the reproduced loss and never certifies it', () => {
  const path = fileURLToPath(new URL('../scripts/cbom-fixture.js', import.meta.url));
  const original = JSON.parse(execFileSync(process.execPath, [path], { encoding: 'utf8' }));
  const converted = structuredClone(original);
  for (const component of converted.components) {
    const algorithm = component.cryptoProperties.algorithmProperties;
    if (algorithm) Object.assign(algorithm, { classicalSecurityLevel: 0, nistQuantumSecurityLevel: 0 });
    for (const occurrence of component.evidence?.occurrences ?? []) delete occurrence.line;
  }
  converted.metadata.timestamp = converted.metadata.timestamp.replace('.000Z', 'Z');
  assert.throws(() => assertCbomRoundtrip(original, converted), /CBOM semantic content changed/);
  const result = diagnosePinnedXmlConversion(original, converted);
  assert.equal(result.status, 'unsupported');
  assert.equal(result.removedLines, 22);
  assert.equal(result.addedSecurityLevels, original.components.filter(item => item.cryptoProperties.algorithmProperties).length * 2);
  assert.equal(diagnosePinnedXmlConversion(original, original).status, 'passed');
  for (const mutate of [
    bom => bom.properties.pop(),
    bom => { bom.components[0].evidence.occurrences[0].location = 'changed.js'; },
    bom => { bom.components.find(item => item.cryptoProperties.algorithmProperties).cryptoProperties.algorithmProperties.classicalSecurityLevel = 1; },
    bom => { bom.metadata.timestamp = '2026-01-02T00:00:00Z'; },
    bom => { bom.properties.find(item => item.name === 'cryptobridge:candidate-groups').value = '[]'; },
    bom => { bom.components[0].evidence.occurrences[0].line = 1; }
  ]) {
    const changed = structuredClone(converted);
    mutate(changed);
    assert.throws(() => diagnosePinnedXmlConversion(original, changed), /Unexpected external CBOM conversion difference/);
  }
  assert.equal(original.metadata.timestamp, '2026-01-01T00:00:00.000Z');
});

test('pinned JSON converter diagnostic rejects unrelated validation failures', () => {
  const xml = '<bom>\n  <executionEnvironment xsi:nil="true" />\n</bom>\n';
  const diagnostic = "Validation failed at line number 2 and position 4: If the 'nillable' attribute is false in the schema, the 'xsi:nil' attribute must not be present in the instance.";
  const log = 'Validating XML BOM...\n' + diagnostic + '\nBOM is not valid.\n';
  assert.deepEqual(diagnosePinnedJsonConversion(log, xml), {
    status: 'unsupported', reason: 'pinned-json-to-xml-converter-invalid-nil', line: 2, position: 4
  });
  for (const changed of [
    log + 'Unrelated validation failure\n',
    log.replace('BOM is not valid.', 'BOM is valid.'),
    log.replace('line number 2', 'line number 1'),
    log.replace('line number 2', 'line number 900'),
    log.replace('position 4', 'position 900'),
    log.replace('nillable', 'other'),
    log.replace(diagnostic, diagnostic + '\n' + diagnostic)
  ]) assert.throws(() => diagnosePinnedJsonConversion(changed, xml));
  assert.throws(() => diagnosePinnedJsonConversion(log, xml.replace('executionEnvironment', 'other')));
  assert.throws(() => diagnosePinnedJsonConversion(log, xml.replace('true', 'false')));
});
