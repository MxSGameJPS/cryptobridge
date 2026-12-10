import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';

function operation(families, extra = {}) {
  return { file: 'private/source.js', confidence: 'static-call', algorithm: null,
    purpose: 'signature', possibleAlgorithms: families, possibleAlgorithmsIncomplete: true, ...extra };
}

function report(operations) {
  return { schemaVersion: '1.1', operations };
}

function properties(bom) {
  return Object.fromEntries(bom.properties.map(item => [item.name, item.value]));
}

test('CBOM preserves candidate sets, purpose, role and uncertainty without creating assets', () => {
  const operations = [
    operation(['ML-DSA','Ed25519','ML-DSA']),
    operation(['Ed25519','ML-DSA']),
    operation(['Ed25519','ML-DSA'], { possibleAlgorithmsIncomplete: false }),
    operation(['Ed25519','ML-DSA'], { algorithmRole: 'allowlist' }),
    operation(['Ed25519','ML-DSA'], { purpose: 'verification' }),
    operation(['P-256']),
    operation([])
  ];
  const bom = toCbom(report(operations));
  const props = properties(bom);
  const groups = JSON.parse(props['cryptobridge:candidate-groups']);
  assert.equal(groups.length, 5);
  assert.equal(groups.reduce((sum, group) => sum + group.count, 0), 6);
  assert.deepEqual(groups.find(group => group.count === 2), {
    purpose: 'signature', role: 'operation', possibleAlgorithms: ['Ed25519','ML-DSA'], incomplete: true, count: 2
  });
  assert.ok(groups.some(group => group.role === 'allowlist'));
  assert.ok(groups.some(group => !group.incomplete));
  assert.ok(groups.some(group => group.purpose === 'verification'));
  assert.equal(props['cryptobridge:unresolved-operations'], '7');
  assert.deepEqual(bom.components, []);
  assert.deepEqual(toCbom(report([...operations].reverse())), bom);
  assert.ok(!JSON.stringify(bom).includes('private/source.js'));
  assert.ok(!toCbomXml(report(operations)).includes('private/source.js'));
  assert.ok(toCbomXml(report(operations)).includes('cryptobridge:candidate-groups'));
});

test('CBOM candidate detail limits omit whole groups deterministically but preserve aggregate counts', () => {
  for (const operations of [
    Array.from({ length: 257 }, (_, i) => operation(['family-' + i])),
    [operation(Array.from({ length: 33 }, (_, i) => 'family-' + i))]
  ]) {
    const bom = toCbom(report(operations));
    const props = properties(bom);
    assert.equal(props['cryptobridge:candidate-groups'], undefined);
    assert.equal(props['cryptobridge:candidate-group-detail'], 'omitted: group or family limit exceeded');
    assert.equal(props['cryptobridge:unresolved-operations'], String(operations.length));
    assert.equal(Object.keys(JSON.parse(props['cryptobridge:possible-algorithm-counts'])).length,
      operations.length === 1 ? 33 : 257);
    assert.deepEqual(toCbom(report([...operations].reverse())), bom);
    assert.deepEqual(bom.components, []);
  }
});

test('CBOM candidate occurrences are opt-in, relative, grouped and deterministic', () => {
  const operations = [
    operation(['ML-DSA', 'Ed25519'], { file: 'src/b.js', line: 4 }),
    operation(['Ed25519', 'ML-DSA'], { file: 'src/a.js', line: 2 }),
    operation(['Ed25519', 'ML-DSA'], { file: 'src/a.js', line: 2 }),
    operation(['Ed25519', 'ML-DSA'], { file: 'src/a.js', line: 0 }),
    operation(['Ed25519', 'ML-DSA'], { file: '../private.js', line: 1 }),
    operation(['Ed25519', 'ML-DSA'], { file: '/private.js', line: 1 }),
    operation(['Ed25519', 'ML-DSA'], { file: 'C:\\private.js', line: 1 }),
    operation(['Ed25519', 'ML-DSA'], { file: 'src/a.js', line: 2, algorithmRole: 'allowlist' })
  ];
  const input = report(operations);
  const defaultBom = toCbom(input);
  assert.ok(!JSON.stringify(defaultBom).includes('src/a.js'));
  assert.ok(!toCbomXml(input).includes('src/a.js'));
  const options = { includeLocations: true };
  const bom = toCbom(input, options);
  const groups = JSON.parse(properties(bom)['cryptobridge:candidate-groups']);
  assert.deepEqual(groups.find(group => group.role === 'operation').occurrences, [
    { location: 'src/a.js' }, { location: 'src/a.js', line: 2 }, { location: 'src/b.js', line: 4 }
  ]);
  assert.equal(groups.find(group => group.role === 'operation').count, 7);
  assert.deepEqual(groups.find(group => group.role === 'operation').locationCoverage,
    { withLine: 3, fileOnly: 1, omitted: 3 });
  assert.deepEqual(groups.find(group => group.role === 'allowlist').locationCoverage,
    { withLine: 1, fileOnly: 0, omitted: 0 });
  assert.ok(JSON.parse(properties(defaultBom)['cryptobridge:candidate-groups'])
    .every(group => !Object.hasOwn(group, 'locationCoverage')));
  assert.deepEqual(groups.find(group => group.role === 'allowlist').occurrences, [{ location: 'src/a.js', line: 2 }]);
  assert.deepEqual(bom.components, []);
  assert.deepEqual(toCbom(report([...operations].reverse()), options), bom);
  assert.ok(toCbomXml(input, options).includes('src/a.js'));
  assert.ok(!JSON.stringify(bom).includes('private.js'));
});

test('CBOM candidate location limit omits all locations, not groups or counts', () => {
  const operations = Array.from({ length: 256 }, (_, i) => operation(['Ed25519'], { file: 'src/a.js', line: i + 1 }));
  const options = { includeLocations: true };
  const atLimit = properties(toCbom(report(operations), options));
  assert.equal(JSON.parse(atLimit['cryptobridge:candidate-groups'])[0].occurrences.length, 256);
  assert.deepEqual(JSON.parse(atLimit['cryptobridge:candidate-groups'])[0].locationCoverage,
    { withLine: 256, fileOnly: 0, omitted: 0 });
  assert.equal(atLimit['cryptobridge:candidate-location-detail'], undefined);
  operations.push(operation(['ML-DSA'], { file: 'src/a.js', line: 1 }));
  const input = report(operations);
  const bom = toCbom(input, options);
  const props = properties(bom);
  assert.equal(props['cryptobridge:candidate-location-detail'], 'omitted: location limit exceeded');
  assert.equal(props['cryptobridge:candidate-groups'], properties(toCbom(input))['cryptobridge:candidate-groups']);
  assert.deepEqual(toCbom(report([...operations].reverse()), options), bom);
  assert.ok(!JSON.stringify(bom).includes('src/a.js'));
  assert.ok(toCbomXml(input, options).includes('cryptobridge:candidate-location-detail'));
});

test('CBOM location coverage distinguishes unusable paths from missing lines and duplicate evidence', () => {
  const input = report([
    operation(['Ed25519'], { file: '', line: 1 }),
    operation(['Ed25519'], { file: 'src/../secret.js', line: 2 }),
    operation(['ML-DSA'], { file: 'src/a.js', line: 1.5 }),
    operation(['ML-DSA'], { file: 'src/a.js', line: Number.MAX_SAFE_INTEGER + 1 }),
    operation(['ML-DSA'], { file: 'src/a.js', line: 1 }),
    operation(['ML-DSA'], { file: 'src/a.js', line: 1 })
  ]);
  const options = { includeLocations: true };
  const bom = toCbom(input, options);
  const groups = JSON.parse(properties(bom)['cryptobridge:candidate-groups']);
  const omitted = groups.find(group => group.possibleAlgorithms[0] === 'Ed25519');
  assert.deepEqual(omitted.locationCoverage, { withLine: 0, fileOnly: 0, omitted: 2 });
  assert.equal(omitted.occurrences, undefined);
  const partial = groups.find(group => group.possibleAlgorithms[0] === 'ML-DSA');
  assert.deepEqual(partial.locationCoverage, { withLine: 2, fileOnly: 2, omitted: 0 });
  assert.deepEqual(partial.occurrences, [{ location: 'src/a.js' }, { location: 'src/a.js', line: 1 }]);
  for (const group of groups) {
    const { withLine, fileOnly, omitted } = group.locationCoverage;
    assert.equal(withLine + fileOnly + omitted, group.count);
  }
  assert.deepEqual(toCbom(report([...input.operations].reverse()), options), bom);
  assert.ok(toCbomXml(input, options).includes('locationCoverage'));
  assert.ok(!JSON.stringify(bom).includes('secret.js'));
});

test('CBOM candidate location coverage excludes invalid XML Unicode consistently', () => {
  const input = report([
    operation(['Ed25519'], { file: 'src/valid-\u{1F4BB}.js', line: 2 }),
    operation(['Ed25519'], { file: 'src/invalid-\uFFFE.js', line: 3 }),
    operation(['Ed25519'], { file: 'src/invalid-\uD800.js', line: 4 })
  ]);
  const options = { includeLocations: true };
  const bom = toCbom(input, options);
  const group = JSON.parse(properties(bom)['cryptobridge:candidate-groups'])[0];
  assert.deepEqual(group.locationCoverage, { withLine: 1, fileOnly: 0, omitted: 2 });
  assert.deepEqual(group.occurrences, [{ location: 'src/valid-\u{1F4BB}.js', line: 2 }]);
  assert.doesNotMatch(JSON.stringify(bom), /invalid-/);
  assert.doesNotMatch(toCbomXml(input, options), /invalid-/);
});

test('empty candidate sets remain unresolved but do not count as partial alternatives', () => {
  const operations = [
    operation([]), operation([], { possibleAlgorithmsIncomplete: false }),
    operation(['Ed25519', 'Ed25519']), operation(['ML-DSA'], { possibleAlgorithmsIncomplete: false }),
    operation(undefined)
  ];
  const input = report(operations);
  const bom = toCbom(input);
  const props = properties(bom);
  assert.equal(props['cryptobridge:unresolved-operations'], '5');
  assert.equal(props['cryptobridge:partial-alternative-operations'], '1');
  assert.deepEqual(JSON.parse(props['cryptobridge:possible-algorithm-counts']), { Ed25519: 1, 'ML-DSA': 1 });
  const groups = JSON.parse(props['cryptobridge:candidate-groups']);
  assert.equal(groups.filter(group => group.incomplete).reduce((sum, group) => sum + group.count, 0), 1);
  assert.deepEqual(toCbom(report([...operations].reverse())), bom);
  assert.match(toCbomXml(input), /name="cryptobridge:partial-alternative-operations">1<\/property>/);
  const empty = properties(toCbom(report([operation([])])));
  assert.equal(empty['cryptobridge:unresolved-operations'], '1');
  assert.equal(empty['cryptobridge:partial-alternative-operations'], undefined);
});


test('opt-in candidate components expose family names without claiming resolved operations', () => {
  const input = report([
    operation(['P-256', 'ML-KEM', 'P-256'], { line: 2 }),
    operation(['ML-KEM', 'none'], { algorithmRole: 'allowlist', line: 3 }),
    operation(['P-256'], { algorithm: 'P-256', possibleAlgorithms: undefined, line: 4 }),
    operation([])
  ]);
  const defaults = toCbom(input);
  assert.deepEqual(toCbom(input, { includeCandidateComponents: false }), defaults);
  const options = { includeCandidateComponents: true, includeLocations: true };
  const bom = toCbom(input, options);
  const candidates = bom.components.filter(item => item['bom-ref'].startsWith('crypto-candidate:'));
  assert.deepEqual(candidates.map(item => item.name), ['ML-KEM', 'P-256']);
  assert.equal(new Set(bom.components.map(item => item['bom-ref'])).size, 3);
  assert.equal(bom.components.filter(item => item.name === 'P-256').length, 2);
  assert.deepEqual(candidates[0].cryptoProperties.algorithmProperties, { primitive: 'kem' });
  assert.deepEqual(candidates[1].cryptoProperties.algorithmProperties, { curve: 'secp256r1' });
  for (const item of candidates) {
    const props = properties(item);
    assert.equal(props['cryptobridge:evidence-kind'], 'unresolved-candidate');
    assert.equal(props['cryptobridge:identity-resolution'], 'possible-algorithm-family');
    assert.equal(props['cryptobridge:occurrence-count'], undefined);
    assert.equal(props['cryptobridge:purpose'], undefined);
    assert.equal(props['cryptobridge:candidate-operation-count'], item.name === 'ML-KEM' ? '2' : '1');
    assert.equal(item.evidence, undefined);
  }
  assert.equal(properties(bom)['cryptobridge:unresolved-operations'], '3');
  assert.equal(properties(bom)['cryptobridge:possible-algorithm-counts'], properties(defaults)['cryptobridge:possible-algorithm-counts']);
  assert.deepEqual(toCbom(report([...input.operations].reverse()), options), bom);
  const xml = toCbomXml(input, options);
  assert.match(xml, /<name>ML-KEM<\/name>/);
  assert.match(xml, /cryptobridge:evidence-kind">unresolved-candidate/);
  assert.ok(!xml.includes('<name>none</name>'));
  assert.throws(() => toCbom(input, { includeCandidateComponents: 'true' }), /includeCandidateComponents/);
});

test('candidate component projection is bounded and does not erase aggregate evidence', () => {
  const options = { includeCandidateComponents: true };
  const input = report(Array.from({ length: 256 }, (_, i) => operation(['candidate-' + i])));
  const bounded = toCbom(input, options);
  assert.equal(bounded.components.length, 256);
  input.operations.push(operation(['additional']));
  const omitted = toCbom(input, options);
  assert.equal(omitted.components.length, 0);
  assert.equal(properties(omitted)['cryptobridge:candidate-components'], 'omitted: candidate family limit exceeded');
  assert.equal(properties(omitted)['cryptobridge:unresolved-operations'], '257');
  assert.equal(Object.keys(JSON.parse(properties(omitted)['cryptobridge:possible-algorithm-counts'])).length, 257);
  assert.deepEqual(toCbom(report([...input.operations].reverse()), options), omitted);
});
