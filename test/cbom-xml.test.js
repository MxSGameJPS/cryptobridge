import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';

function report(algorithms) {
  return { schemaVersion: '1.1', operations: algorithms.map(algorithm => ({
    file: 'fixture.js', algorithm, confidence: 'static-call'
  })), coverage: { truncated: false }, skipped: [], semanticSkipped: [], inventory: { warnings: [] } };
}

test('XML CBOM preserves known primitives without fabricated optional fields', () => {
  const xml = toCbomXml(report(['ML-KEM', 'RSA', null]));
  assert.match(xml, /<primitive>kem<\/primitive>/);
  assert.match(xml, /<name>RSA<\/name>/);
  assert.match(xml, /name="cryptobridge:unresolved-operations">1<\/property>/);
  assert.doesNotMatch(xml, /xsi:nil|SecurityLevel|executionEnvironment|implementationPlatform/);
  assert.equal((xml.match(/<algorithmProperties>/g) ?? []).length, 1);
});

test('XML CBOM escapes special characters and rejects invalid XML characters', () => {
  assert.match(toCbomXml(report(['A<&"\'\n'])), /A&lt;&amp;&quot;&apos;&#10;/);
  assert.throws(() => toCbomXml(report(['A\u0000'])), /Invalid XML/);
  const empty = toCbomXml(report([null]));
  assert.match(empty, /<tools>[\s\S]*<name>CryptoBridge<\/name>/);
  assert.doesNotMatch(empty, /<component type="cryptographic-asset"/);
});

test('CBOM JSON and XML omit unrepresentable locations without losing asset evidence', () => {
  const paths = ['src/ação-\u{1F4BB}.js', 'src/invalid-\uFFFE.js', 'src/invalid-\uFFFF.js',
    'src/invalid-\uD800.js', 'src/invalid-\uDC00.js', '../private.js'];
  const input = report(paths.map(() => 'SHA-256'));
  input.operations.forEach((operation, index) => Object.assign(operation, { file: paths[index], line: index + 1 }));
  const options = { includeLocations: true };
  const bom = toCbom(input, options);
  const component = bom.components[0];
  assert.deepEqual(component.evidence.occurrences, [{ location: paths[0], line: 1 }]);
  const properties = Object.fromEntries(component.properties.map(({ name, value }) => [name, value]));
  assert.equal(properties['cryptobridge:occurrence-count'], '6');
  assert.equal(properties['cryptobridge:omitted-location-count'], '5');
  const xml = toCbomXml(input, options);
  assert.ok(xml.includes(paths[0]));
  assert.match(xml, /name="cryptobridge:omitted-location-count">5<\/property>/);
  assert.doesNotMatch(xml, /invalid-|private\.js/);
  assert.doesNotMatch(JSON.stringify(bom), /invalid-|private\.js/);
  assert.deepEqual(toCbom({ ...input, operations: [...input.operations].reverse() }, options), bom);
  const defaultBom = toCbom(input);
  assert.equal(defaultBom.components[0].evidence, undefined);
  assert.ok(!defaultBom.components[0].properties.some(item => item.name === 'cryptobridge:omitted-location-count'));
  const invalidOnly = toCbom({ ...input, operations: input.operations.slice(1) }, options);
  assert.equal(invalidOnly.components[0].evidence, undefined);
  assert.ok(invalidOnly.components[0].properties.some(item => item.name === 'cryptobridge:omitted-location-count' && item.value === '5'));
});


test('CBOM resolved groups account for location quality independently of unique sites', () => {
  const input = report(Array(8).fill('SHA-256'));
  const sites = [
    ['src/a.js', 4], ['src/a.js', 4], ['src/a.js', undefined],
    ['src/a.js', 0], ['src/b.js', 1.5], ['src/c.js', -1],
    ['../private.js', 2], ['src/invalid-\uFFFE.js', 3]
  ];
  input.operations.forEach((operation, i) => Object.assign(operation, { file: sites[i][0], line: sites[i][1] }));
  const options = { includeLocations: true };
  const bom = toCbom(input, options);
  const component = bom.components[0];
  const properties = Object.fromEntries(component.properties.map(({ name, value }) => [name, value]));
  assert.equal(properties['cryptobridge:occurrence-count'], '8');
  assert.equal(properties['cryptobridge:omitted-location-count'], '2');
  assert.deepEqual(JSON.parse(properties['cryptobridge:location-coverage']), { withLine: 2, fileOnly: 4, omitted: 2 });
  assert.deepEqual(component.evidence.occurrences, [
    { location: 'src/a.js' }, { location: 'src/a.js', line: 4 },
    { location: 'src/b.js' }, { location: 'src/c.js' }
  ]);
  assert.deepEqual(toCbom({ ...input, operations: [...input.operations].reverse() }, options), bom);
  const xml = toCbomXml(input, options);
  assert.match(xml, /name="cryptobridge:location-coverage">\{&quot;withLine&quot;:2,&quot;fileOnly&quot;:4,&quot;omitted&quot;:2\}<\/property>/);
  assert.doesNotMatch(xml, /private\.js|invalid-/);
  const plain = toCbom(input);
  assert.equal(plain.components[0]['bom-ref'], component['bom-ref']);
  assert.ok(!plain.components[0].properties.some(item => item.name === 'cryptobridge:location-coverage'));
  assert.equal(plain.components[0].evidence, undefined);
});

test('CBOM JSON and XML reject invalid algorithm text consistently', () => {
  for (const name of ['A\u0000', 'A\u000B', 'A\uFFFE', 'A\uFFFF', 'A\uD800', 'A\uDC00']) {
    for (const exportBom of [toCbom, toCbomXml]) {
      assert.throws(() => exportBom(report([name])), /Invalid XML 1.0 algorithm evidence/);
      const candidate = report([null]);
      candidate.operations[0].possibleAlgorithms = ['SHA-256', name];
      assert.throws(() => exportBom(candidate), /Invalid possible algorithm evidence/);
    }
  }
  const name = 'custom-\u{1F4BB}-<&';
  const input = report([name, null]);
  input.operations[1].possibleAlgorithms = [name, 'SHA-256'];
  const bom = toCbom(input);
  assert.equal(bom.components[0].name, name);
  const candidates = bom.properties.find(item => item.name === 'cryptobridge:possible-algorithm-counts');
  assert.equal(JSON.parse(candidates.value)[name], 1);
  assert.match(toCbomXml(input), /custom-\u{1F4BB}-&lt;&amp;/u);
  assert.deepEqual(toCbom({ ...input, operations: [...input.operations].reverse() }), bom);
});
