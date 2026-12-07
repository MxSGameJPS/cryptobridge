import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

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

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [input, output] = process.argv.slice(2);
  if (!input || !output) throw new Error('Usage: cbom-roundtrip.js <original.json> <converted.json>');
  const result = assertCbomRoundtrip(JSON.parse(await readFile(input, 'utf8')), JSON.parse(await readFile(output, 'utf8')));
  console.log(JSON.stringify({ status: 'passed', ...result }, null, 2));
}
