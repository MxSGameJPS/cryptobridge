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

test('closed helper returns resolve a map value or a single record field', () => {
  assert.equal(scan("const suites = new Map([['a','sha256']]); function pick(id) { return suites.get(id); } c.createHash(pick('a'));").algorithm, 'SHA-256');
  assert.equal(scan("const suites = new Map([['a',{type:'ed25519'}]]); function pick(id) { return suites.get(id); } c.generateKeyPairSync(pick('a').type);").algorithm, 'Ed25519');
  const op = scan("const suites = new Map([['a',{type:'ml-kem-768'}]]); function pick(id) { return suites.get(id).type; } c.generateKeyPairSync(pick('a'));");
  assert.equal(op.algorithm, 'ML-KEM');
  assert.equal(op.parameters.parameterSetIdentifier, '768');
});

test('closed helper selection preserves conditional candidates and missing keys', () => {
  const op = scan("const suites = new Map([['a','sha256'],['b','md5']]); function pick(id) { return suites.get(id); } c.createHash(pick(flag ? 'a' : 'b'));");
  assert.equal(op.algorithm, null);
  assert.deepEqual(op.possibleAlgorithms, ['MD5','SHA-256']);
  assert.equal(op.possibleAlgorithmsIncomplete, false);
  const partial = scan("const suites = new Map([['a','sha256']]); function pick(id) { return suites.get(id); } c.createHash(pick(flag ? 'a' : 'missing'));");
  assert.equal(partial.algorithm, null);
  assert.deepEqual(partial.possibleAlgorithms, ['SHA-256']);
  assert.equal(partial.possibleAlgorithmsIncomplete, true);
});

test('closed helper rejects escaping functions, extra statements and unsupported selectors', () => {
  for (const body of [
    "const suites = new Map([['a','sha256']]); function pick(id) { return suites.get(id); } c.createHash(pick(dynamic));",
    "const suites = new Map([['a','sha256']]); function pick(id) { return suites.get(id); } c.createHash(pick('a')); unknown(pick);",
    "const suites = new Map([['a','sha256']]); function pick(id) { return suites.get(id); } c.createHash(pick('a')); unknown(suites);",
    "const suites = new Map([['a','sha256']]); function pick(id) { suites.set(id,'md5'); return suites.get(id); } c.createHash(pick('a'));",
    "const suites = new Map([['a','sha256']]); function pick(id = 'a') { return suites.get(id); } c.createHash(pick('a'));",
    "const suites = new Map([['a','sha256']]); async function pick(id) { return suites.get(id); } c.createHash(pick('a'));",
    "const suites = new Map([['a','sha256']]); export function pick(id) { return suites.get(id); } c.createHash(pick('a'));",
    "const suites = new Map([['a','sha256']]); function pick(id) { return suites.get('a'); } c.createHash(pick('a'));",
    "const suites = new Map([['a','sha256']]); function pick(id) { return suites.get(id); } unknown(); c.createHash(pick('a'));",
    "const suites = new Map([['a','sha256']]); function pick(id) { return suites.get(id); } c.createHash(pick?.('a'));"
  ]) {
    const op = scan(body);
    assert.equal(op.algorithm, null, body);
    assert.equal(op.possibleAlgorithms, undefined, body);
  }
});

test('guarded suite helper resolves a single local lookup after a rejecting guard', () => {
  assert.equal(scan("const suites = new Map([['a','sha256']]); function pick(id) { const value = suites.get(id); if (!value) throw new Error('missing'); return value; } c.createHash(pick('a'));").algorithm, 'SHA-256');
  assert.equal(scan("const suites = new Map([['a',{type:'ed25519'}]]); function pick(id) { const value = suites.get(id); if (!value) { throw new Error('missing'); } return value; } c.generateKeyPairSync(pick('a').type);").algorithm, 'Ed25519');
  const op = scan("const suites = new Map([['a',{type:'ml-kem-768'}]]); function pick(id) { const value = suites.get(id); if (!value) throw new Error('missing'); return value.type; } c.generateKeyPairSync(pick('a'));");
  assert.equal(op.algorithm, 'ML-KEM');
  assert.equal(op.parameters.parameterSetIdentifier, '768');
});

test('guarded suite helper retains uncertainty when a selector may reject', () => {
  const op = scan("const suites = new Map([['a','sha256'],['b','md5']]); function pick(id) { const value = suites.get(id); if (!value) throw new Error('missing'); return value; } c.createHash(pick(flag ? 'a' : 'b'));");
  assert.equal(op.algorithm, null);
  assert.deepEqual(op.possibleAlgorithms, ['MD5','SHA-256']);
  assert.equal(op.possibleAlgorithmsIncomplete, false);
  const partial = scan("const suites = new Map([['a','sha256']]); function pick(id) { const value = suites.get(id); if (!value) throw new Error('missing'); return value; } c.createHash(pick(flag ? 'a' : 'missing'));");
  assert.equal(partial.algorithm, null);
  assert.deepEqual(partial.possibleAlgorithms, ['SHA-256']);
  assert.equal(partial.possibleAlgorithmsIncomplete, true);
  assert.equal(scan("const suites = new Map([['a','sha256']]); function pick(id) { const value = suites.get(id); if (!value) throw new Error('missing'); return value; } c.createHash(pick('missing'));").algorithm, null);
});

test('guarded suite helper rejects mutation, nonterminating guards and unsupported effects', () => {
  for (const body of [
    "let value = suites.get(id); if (!value) throw new Error('missing'); return value;",
    "const value = suites.get(id); if (!other) throw new Error('missing'); return value;",
    "const value = suites.get(id); if (!value) log(); return value;",
    "const value = suites.get(id); if (!value) return 'md5'; return value;",
    "const value = suites.get(id); if (!value) throw new Error(compute()); return value;",
    "const value = suites.get(id); if (!value) throw new Error('missing'); else log(); return value;",
    "const value = suites.get(id); if (!value) { log(); throw new Error('missing'); } return value;",
    "const value = suites.get(id); if (!value) throw new Error('missing'); unknown(value); return value;",
    "const value = suites.get(id); if (!value) throw new Error('missing'); return other;",
    "const value = suites.get(id); if (!value) throw new Error('missing'); return value?.type;"
  ]) {
    const op = scan("const suites = new Map([['a','sha256']]); function pick(id) { " + body + " } c.createHash(pick('a'));");
    assert.equal(op.algorithm, null, body);
    assert.equal(op.possibleAlgorithms, undefined, body);
  }
});
