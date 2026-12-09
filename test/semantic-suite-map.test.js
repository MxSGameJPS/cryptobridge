import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';

function scan(body) {
  const result = analyzeSource('suite-map.mjs', "import * as c from 'node:crypto';\n" + body);
  assert.equal(result.status, 'parsed');
  assert.equal(result.operations.length, 1);
  return result.operations[0];
}

test('closed literal maps resolve selected digest and native key suite fields', () => {
  assert.equal(scan("const suites = new Map([['a','sha256'],['b','md5']]); c.createHash(suites.get('a'));").algorithm, 'SHA-256');
  const op = scan("const suites = new Map([['a',{type:'ml-kem-768'}],['b',{type:'ed25519'}]]); c.generateKeyPairSync(suites.get('a').type);");
  assert.equal(op.algorithm, 'ML-KEM');
  assert.equal(op.parameters.parameterSetIdentifier, '768');
});

test('conditional map selectors retain candidates and missing-key uncertainty', () => {
  const op = scan("const suites = new Map([['a','sha256'],['b','md5']]); c.createHash(suites.get(flag ? 'a' : 'b'));");
  assert.equal(op.algorithm, null);
  assert.deepEqual(op.possibleAlgorithms, ['MD5','SHA-256']);
  assert.equal(op.possibleAlgorithmsIncomplete, false);
  const partial = scan("const suites = new Map([['a','sha256']]); c.createHash(suites.get(flag ? 'a' : 'missing'));");
  assert.equal(partial.algorithm, null);
  assert.deepEqual(partial.possibleAlgorithms, ['SHA-256']);
  assert.equal(partial.possibleAlgorithmsIncomplete, true);
});

test('open, mutated, shadowed or ambiguous maps remain unresolved', () => {
  for (const body of [
    "const suites = new Map([['a','sha256']]); c.createHash(suites.get(id));",
    "const suites = new Map([['a','sha256']]); suites.set('a','md5'); c.createHash(suites.get('a'));",
    "const suites = new Map([['a','sha256']]); c.createHash(suites.get('a')); unknown(suites);",
    "const suites = new Map([['a','sha256'],['a','md5']]); c.createHash(suites.get('a'));",
    "const Map = CustomMap; const suites = new Map([['a','sha256']]); c.createHash(suites.get('a'));",
    "export const suites = new Map([['a','sha256']]); c.createHash(suites.get('a'));",
    "const suites = new Map([['a',{get type(){return 'sha256'}}]]); c.createHash(suites.get('a').type);",
    "const suites = new Map([['a',{type:'sha256',...other}]]); c.createHash(suites.get('a').type);",
    "const suites = new Map([['a','sha256']]); c.createHash(suites.get('missing'));",
    "const suites = new Map([['a','sha256']]); c.createHash(suites?.get('a'));"
  ]) {
    const op = scan(body);
    assert.equal(op.algorithm, null, body);
    assert.equal(op.possibleAlgorithms, undefined, body);
  }
});
