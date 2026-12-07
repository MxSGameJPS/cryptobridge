import { test } from 'node:test';
import assert from 'node:assert/strict';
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
