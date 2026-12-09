import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

function sortedProperties(properties = []) {
  return properties.map(({ name, value }) => ({ name, value }))
    .sort((a, b) => a.name.localeCompare(b.name) || a.value.localeCompare(b.value));
}

export function cbomProjection(bom) {
  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.equal(bom.specVersion, '1.6');
  assert.ok(Array.isArray(bom.components));
  const components = bom.components.map(component => ({
    type: component.type,
    ref: component['bom-ref'],
    name: component.name,
    cryptoProperties: component.cryptoProperties,
    ...(component.evidence ? { evidence: component.evidence } : {}),
    properties: sortedProperties(component.properties)
  })).sort((a, b) => a.ref.localeCompare(b.ref));
  assert.equal(new Set(components.map(component => component.ref)).size, components.length);
  return { version: bom.version, serialNumber: bom.serialNumber, metadata: bom.metadata, components, properties: sortedProperties(bom.properties) };
}

export function assertCbomRoundtrip(original, converted) {
  const expected = cbomProjection(original);
  const actual = cbomProjection(converted);
  assert.deepEqual(actual, expected, 'CBOM semantic content changed during conversion');
  return {
    components: expected.components.length,
    componentProperties: expected.components.reduce((count, component) => count + component.properties.length, 0),
    documentProperties: expected.properties.length
  };
}

export function diagnosePinnedXmlConversion(original, converted) {
  const expected = cbomProjection(original);
  const actual = cbomProjection(converted);
  if (isDeepStrictEqual(actual, expected)) return { status: 'passed', ...assertCbomRoundtrip(original, converted) };
  const reproduced = structuredClone(expected);
  let removedLines = 0;
  let addedSecurityLevels = 0;
  for (const component of reproduced.components) {
    const algorithm = component.cryptoProperties?.algorithmProperties;
    if (algorithm) {
      assert.ok(!Object.hasOwn(algorithm, 'classicalSecurityLevel') &&
        !Object.hasOwn(algorithm, 'nistQuantumSecurityLevel'), 'Expected unclassified fixture algorithms');
      algorithm.classicalSecurityLevel = 0;
      algorithm.nistQuantumSecurityLevel = 0;
      addedSecurityLevels += 2;
    }
    for (const occurrence of component.evidence?.occurrences ?? []) {
      if (Object.hasOwn(occurrence, 'line')) {
        delete occurrence.line;
        removedLines++;
      }
    }
  }
  assert.ok(removedLines && addedSecurityLevels, 'Expected pinned conversion defect fixture');
  assert.match(reproduced.metadata.timestamp, /\.000Z$/);
  reproduced.metadata.timestamp = reproduced.metadata.timestamp.replace(/\.000Z$/, 'Z');
  assert.deepEqual(actual, reproduced, 'Unexpected external CBOM conversion difference');
  return { status: 'unsupported', reason: 'pinned-xml-to-json-converter-loss',
    removedLines, addedSecurityLevels, timestampFormatChanged: true };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [input, output, mode, ...extra] = process.argv.slice(2);
  if (!input || !output || extra.length || (mode !== undefined && mode !== '--diagnose-pinned-xml-converter')) {
    throw new Error('Usage: cbom-roundtrip.js <original.json> <converted.json> [--diagnose-pinned-xml-converter]');
  }
  const original = JSON.parse(await readFile(input, 'utf8'));
  const converted = JSON.parse(await readFile(output, 'utf8'));
  const result = mode ? diagnosePinnedXmlConversion(original, converted) :
    { status: 'passed', ...assertCbomRoundtrip(original, converted) };
  console.log(JSON.stringify(result, null, 2));
}
