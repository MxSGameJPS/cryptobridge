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

const purposeTable = "const suites = new Map([['a',{purpose:'signature',type:'ed25519',digest:null}],['b',{purpose:'kem',type:'ml-kem-768'}],['c',{purpose:'signature',type:'ml-dsa-65',digest:null}]]);";
const purposeHelper = "function pick(id,purpose) { const suite = suites.get(id); if (!suite || (purpose && suite.purpose !== purpose)) throw new Error('unsupported'); return suite; }";

test('purpose-filtered helper resolves only a matching literal suite', () => {
  const signature = scan(purposeTable + purposeHelper + " c.generateKeyPairSync(pick('a','signature').type);");
  assert.equal(signature.algorithm, 'Ed25519');
  const kem = scan(purposeTable + purposeHelper + " c.generateKeyPairSync(pick('b','kem').type);");
  assert.equal(kem.algorithm, 'ML-KEM');
  assert.equal(kem.parameters.parameterSetIdentifier, '768');
  assert.equal(scan(purposeTable + purposeHelper + " c.generateKeyPairSync(pick('b','signature').type);").algorithm, null);
  assert.equal(scan(purposeTable + purposeHelper + " c.generateKeyPairSync(pick('missing','signature').type);").algorithm, null);
});

test('purpose rejection remains incomplete for conditional suite selectors', () => {
  const partial = scan(purposeTable + purposeHelper + " c.generateKeyPairSync(pick(flag ? 'a' : 'b','signature').type);");
  assert.equal(partial.algorithm, null);
  assert.deepEqual(partial.possibleAlgorithms, ['Ed25519']);
  assert.equal(partial.possibleAlgorithmsIncomplete, true);
  const complete = scan(purposeTable + purposeHelper + " c.generateKeyPairSync(pick(flag ? 'a' : 'c','signature').type);");
  assert.equal(complete.algorithm, null);
  assert.deepEqual(complete.possibleAlgorithms, ['Ed25519','ML-DSA']);
  assert.equal(complete.possibleAlgorithmsIncomplete, false);
});

test('purpose-filtered helper rejects open purpose and altered guard semantics', () => {
  for (const [table, helper, call] of [
    [purposeTable,purposeHelper,"pick('a',dynamic).type"],
    [purposeTable,purposeHelper,"pick('a','').type"],
    [purposeTable,purposeHelper.replace('!==','==='),"pick('a','signature').type"],
    [purposeTable,purposeHelper.replace('purpose &&','purpose ||'),"pick('a','signature').type"],
    [purposeTable,purposeHelper.replace('suite.purpose','suite.type'),"pick('a','signature').type"],
    [purposeTable,purposeHelper.replace('return suite;','return suite; unknown(purpose);'),"pick('a','signature').type"],
    [purposeTable.replace("purpose:'signature'","purpose:dynamic"),purposeHelper,"pick('a','signature').type"],
    [purposeTable.replace("digest:null","digest:compute()"),purposeHelper,"pick('a','signature').type"],
    [purposeTable.replace("type:'ed25519'","type:null"),purposeHelper,"pick('a','signature').type"]
  ]) {
    const op = scan(table + helper + " c.generateKeyPairSync(" + call + ");");
    assert.equal(op.algorithm, null, call + helper + table);
    assert.equal(op.possibleAlgorithms, undefined);
  }
});

function providerMethod(body) {
  return "export const provider = Object.freeze({ generate(id) { " + body + " } });";
}

test('closed method parameter retains purpose-filtered candidates without asserting a selected algorithm', () => {
  const op = scan(purposeTable + purposeHelper + providerMethod("const suite = pick(id,'signature'); return c.generateKeyPairSync(suite.type);"));
  assert.equal(op.algorithm, null);
  assert.deepEqual(op.possibleAlgorithms, ['Ed25519','ML-DSA']);
  assert.equal(op.possibleAlgorithmsIncomplete, true);
  const kem = scan(purposeTable + purposeHelper + providerMethod("const suite = pick(id,'kem'); return c.generateKeyPairSync(suite.type);"));
  assert.equal(kem.algorithm, null);
  assert.deepEqual(kem.possibleAlgorithms, ['ML-KEM']);
  assert.equal(kem.possibleAlgorithmsIncomplete, true);
});

test('closed method can omit the purpose argument without inventing a filter', () => {
  const op = scan(purposeTable + purposeHelper + providerMethod("const suite = pick(id); return c.generateKeyPairSync(suite.type);"));
  assert.equal(op.algorithm, null);
  assert.deepEqual(op.possibleAlgorithms, ['Ed25519','ML-DSA','ML-KEM']);
  assert.equal(op.possibleAlgorithmsIncomplete, true);
  const plain = scan(purposeTable + purposeHelper + "export const provider = { generate(id) { const suite = pick(id,'kem'); return c.generateKeyPairSync(suite.type); } };");
  assert.deepEqual(plain.possibleAlgorithms, ['ML-KEM']);
  assert.equal(plain.possibleAlgorithmsIncomplete, true);
});

test('closed method rejects mutation, extra effects, escapes and unsupported method shapes', () => {
  for (const body of [
    providerMethod("let suite = pick(id,'signature'); return c.generateKeyPairSync(suite.type);"),
    providerMethod("const suite = pick(id,'signature'); suite.type = 'ed25519'; return c.generateKeyPairSync(suite.type);"),
    providerMethod("const suite = pick(id,'signature'); unknown(suite); return c.generateKeyPairSync(suite.type);"),
    providerMethod("const suite = pick(dynamic,'signature'); return c.generateKeyPairSync(suite.type);"),
    providerMethod("const suite = pick(id,dynamic); return c.generateKeyPairSync(suite.type);"),
    providerMethod("const suite = pick(id,'signature'); return c.generateKeyPairSync(suite.type, suite);"),
    providerMethod("const suite = pick(id,'signature'); return c.generateKeyPairSync(suite?.type);"),
    "export const provider = { generate(id) { const suite = pick(id,'signature'); return c.generateKeyPairSync(suite.type); }, other() {} };",
    "export const provider = { async generate(id) { const suite = pick(id,'signature'); return c.generateKeyPairSync(suite.type); } };",
    "export const provider = { generate(id = 'a') { const suite = pick(id,'signature'); return c.generateKeyPairSync(suite.type); } };"
  ]) {
    const op = scan(purposeTable + purposeHelper + body);
    assert.equal(op.algorithm, null, body);
    assert.equal(op.possibleAlgorithms, undefined, body);
  }
});

function scanMethods(body) {
  const result = analyzeSource('suite-methods.mjs', "import * as c from 'node:crypto';\n" + purposeTable + purposeHelper + body);
  assert.equal(result.status, 'parsed');
  return result.operations;
}

const sharedMethods = "export const provider = Object.freeze({ signature(id) { const suite = pick(id,'signature'); return c.generateKeyPairSync(suite.type); }, kem(id) { const suite = pick(id,'kem'); return c.generateKeyPairSync(suite.type); } });";

test('shared closed helper retains separate candidate sets for multiple methods', () => {
  const operations = scanMethods(sharedMethods);
  assert.equal(operations.length, 2);
  assert.deepEqual(operations.map(op => op.algorithm), [null, null]);
  assert.deepEqual(operations.map(op => op.possibleAlgorithms), [['Ed25519','ML-DSA'], ['ML-KEM']]);
  assert.ok(operations.every(op => op.possibleAlgorithmsIncomplete === true));
});

test('shared closed methods preserve omitted purpose and independent local bindings', () => {
  const operations = scanMethods(sharedMethods.replace("pick(id,'kem')","pick(id)"));
  assert.equal(operations.length, 2);
  assert.deepEqual(operations.map(op => op.possibleAlgorithms), [['Ed25519','ML-DSA'], ['Ed25519','ML-DSA','ML-KEM']]);
  assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithmsIncomplete === true));
});

test('shared closed methods reject escapes, mutations and unsupported sibling methods', () => {
  for (const body of [
    sharedMethods + " unknown(pick);",
    sharedMethods + " unknown(suites);",
    sharedMethods.replace("return c.generateKeyPairSync(suite.type); }, kem","unknown(suite); return c.generateKeyPairSync(suite.type); }, kem"),
    sharedMethods.replace("pick(id,'kem')","pick(id,dynamic)"),
    sharedMethods.replace("pick(id,'kem')","other(id,'kem')"),
    sharedMethods.replace("kem(id)","async kem(id)"),
    sharedMethods.replace("kem(id)","signature(id)"),
    sharedMethods.replace("kem(id)","[name](id)"),
    sharedMethods.replace("kem(id)","kem(id, extra)"),
    sharedMethods.replace("return c.generateKeyPairSync(suite.type); } });","suite.type = 'ed25519'; return c.generateKeyPairSync(suite.type); } });"),
    sharedMethods.replace("kem(id)","kem(id = 'b')")
  ]) {
    const operations = scanMethods(body);
    assert.equal(operations.length, 2, body);
    assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithms === undefined), body);
  }
});

test('shared methods allow bounded literal provider metadata', () => {
  const operations = scanMethods(sharedMethods.replace('Object.freeze({', "Object.freeze({ id:'node-crypto', label:'provider',"));
  assert.equal(operations.length, 2);
  assert.deepEqual(operations.map(op => op.possibleAlgorithms), [['Ed25519','ML-DSA'], ['ML-KEM']]);
  assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithmsIncomplete === true));
});

test('shared methods allow additional required parameters passed once as direct arguments', () => {
  const operations = scanMethods(sharedMethods.replace('signature(id)', 'signature(id, options)')
    .replace('c.generateKeyPairSync(suite.type); }, kem', 'c.generateKeyPairSync(suite.type, options); }, kem'));
  assert.equal(operations.length, 2);
  assert.deepEqual(operations.map(op => op.possibleAlgorithms), [['Ed25519','ML-DSA'], ['ML-KEM']]);
  assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithmsIncomplete === true));
});

test('provider metadata and additional parameters reject ambiguous or effectful shapes', () => {
  for (const metadata of [
    "id:compute(),", "id:dynamic,", "id:{name:'node'},", "get id(){return 'node'},",
    "...metadata,", "[name]:'node',", "signature:'node',", "__proto__:'node',",
    "id:'a', id:'b',"
  ]) {
    const body = sharedMethods.replace('Object.freeze({', 'Object.freeze({' + metadata);
    const operations = scanMethods(body);
    assert.equal(operations.length, 2, body);
    assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithms === undefined), body);
  }
  for (const [params, argument] of [
    ['id, options = {}', 'options'], ['id, ...options', 'options'], ['id, options', 'options, options'],
    ['id, options', 'compute(options)'], ['id, options', '{ options }'],
    ['id, options', 'options = {}'], ['id, options', 'other']
  ]) {
    const body = sharedMethods.replace('signature(id)', 'signature(' + params + ')')
      .replace('c.generateKeyPairSync(suite.type); }, kem', 'c.generateKeyPairSync(suite.type, ' + argument + '); }, kem');
    const operations = scanMethods(body);
    assert.equal(operations.length, 2, body);
    assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithms === undefined), body);
  }
});

const projectedMetadata = "suites:Object.freeze([...suites].map(([id,suite])=>Object.freeze({id,purpose:suite.purpose}))),";

test('frozen suite metadata projects only identifiers and purposes without losing candidates', () => {
  const operations = scanMethods(sharedMethods.replace('Object.freeze({', "Object.freeze({ id:'node-crypto'," + projectedMetadata));
  assert.equal(operations.length, 2);
  assert.deepEqual(operations.map(op => op.possibleAlgorithms), [['Ed25519','ML-DSA'], ['ML-KEM']]);
  assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithmsIncomplete === true));
});

test('suite metadata projections reject escapes, alternate receivers and unsupported callbacks', () => {
  for (const metadata of [
    projectedMetadata.replace('[...suites]', '[...other]'),
    projectedMetadata.replace('Object.freeze({id,purpose:suite.purpose})', '({id,purpose:suite.purpose})'),
    projectedMetadata.replace('purpose:suite.purpose', 'purpose:suite'),
    projectedMetadata.replace('purpose:suite.purpose', 'purpose:suite.type'),
    projectedMetadata.replace('purpose:suite.purpose', 'purpose:unknown(suite.purpose)'),
    projectedMetadata.replace('purpose:suite.purpose', 'purpose:suite.purpose,record:suite'),
    projectedMetadata.replace('([id,suite])', '([id,suite = {}])'),
    projectedMetadata.replace('([id,suite])', '([id,...suite])'),
    projectedMetadata.replace('([id,suite])', 'async ([id,suite])'),
    projectedMetadata.replace('.map(', '?.map('),
    projectedMetadata.replace('[...suites]', '[...suites,...other]'),
    projectedMetadata.replace('Object.freeze([...suites]', 'freeze([...suites]')
  ]) {
    const body = sharedMethods.replace('Object.freeze({', 'Object.freeze({' + metadata);
    const operations = scanMethods(body);
    assert.equal(operations.length, 2, body);
    assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithms === undefined), body);
  }
  const projected = sharedMethods.replace('Object.freeze({', 'Object.freeze({' + projectedMetadata);
  for (const suffix of [' unknown(suites);', " suites.set('a',{purpose:'signature',type:'md5'});"]) {
    const operations = scanMethods(projected + suffix);
    assert.equal(operations.length, 2);
    assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithms === undefined));
  }
});

test('shared suite methods allow inert declarations between helper and provider', () => {
  const body = "function requireBytes(value) { if (!value) throw new Error('missing'); } " +
    "const limit = 255; const order = 0x1234n; const label = 'provider'; " + sharedMethods;
  const operations = scanMethods(body);
  assert.equal(operations.length, 2);
  assert.deepEqual(operations.map(op => op.possibleAlgorithms), [['Ed25519','ML-DSA'], ['ML-KEM']]);
  assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithmsIncomplete === true));
});

test('shared suite methods retain candidates through a single immutable field alias', () => {
  const body = sharedMethods.replace('return c.generateKeyPairSync(suite.type);',
    'const type = suite.type; return c.generateKeyPairSync(type);');
  const operations = scanMethods(body);
  assert.equal(operations.length, 2);
  assert.deepEqual(operations.map(op => op.possibleAlgorithms), [['Ed25519','ML-DSA'], ['ML-KEM']]);
  assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithmsIncomplete === true));
});

test('intervening declarations and field aliases reject effects or untracked references', () => {
  for (const prefix of [
    'unknown(); ', 'const limit = compute(); ', 'let limit = 255; ',
    'export const limit = 255; ', 'const record = {}; ',
    'function leak() { return suites; } ', 'function leak() { return pick; } ',
    'async function helper() {} ', 'function* helper() {} '
  ]) {
    const operations = scanMethods(prefix + sharedMethods);
    assert.equal(operations.length, 2, prefix);
    assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithms === undefined), prefix);
  }
  for (const replacement of [
    'let type = suite.type; return c.generateKeyPairSync(type);',
    'const type = suite.type; return c.generateKeyPairSync(type, type);',
    'const type = suite.type; return c.generateKeyPairSync(other);',
    'const type = suite?.type; return c.generateKeyPairSync(type);',
    'const type = suite.type; type = "ed25519"; return c.generateKeyPairSync(type);'
  ]) {
    const body = sharedMethods.replace('return c.generateKeyPairSync(suite.type);', replacement);
    const operations = scanMethods(body);
    assert.equal(operations.length, 2, body);
    assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithms === undefined), body);
  }
});

const curveTable = purposeTable.replace("['c',{purpose:'signature',type:'ml-dsa-65',digest:null}]",
  "['c',{purpose:'signature',type:'ml-dsa-65',digest:null}],['d',{purpose:'signature',type:'ec',curve:'prime256v1',digest:'sha256'}]");
const curveProvider = "export const provider = Object.freeze({ generate(id) { const suite = pick(id); " +
  "const options = suite.curve ? {namedCurve:suite.curve} : {}; return c.generateKeyPairSync(suite.type, options); } });";

test('native generation retains correlated curve candidates from closed suite records in JS and TS', () => {
  for (const [file, body] of [
    ['curve.mjs', curveProvider],
    ['curve.ts', curveProvider.replace('generate(id)', 'generate(id: string)')]
  ]) {
    const result = analyzeSource(file, "import * as c from 'node:crypto';\n" + curveTable + purposeHelper + body);
    assert.equal(result.status, 'parsed');
    assert.equal(result.operations.length, 1);
    const op = result.operations[0];
    assert.equal(op.algorithm, null);
    assert.deepEqual(op.possibleAlgorithms, ['Ed25519','ML-DSA','ML-KEM','P-256']);
    assert.equal(op.possibleAlgorithmsIncomplete, true);
  }
});

test('unknown or incompatible curve fields do not become algorithm candidates', () => {
  for (const table of [
    curveTable.replace("curve:'prime256v1'", "curve:'rsa'"),
    curveTable.replace("curve:'prime256v1',", ""),
    curveTable.replace("type:'ec',curve:'prime256v1'", "type:'rsa',curve:'prime256v1'"),
    curveTable.replace("type:'ec',curve:'prime256v1',", "type:'prime256v1',")
  ]) {
    const op = scan(table + purposeHelper + curveProvider);
    assert.equal(op.algorithm, null);
    assert.deepEqual(op.possibleAlgorithms, ['Ed25519','ML-DSA','ML-KEM']);
    assert.equal(op.possibleAlgorithmsIncomplete, true);
  }
});

test('curve option recognition rejects uncorrelated records, effects and unsupported call shapes', () => {
  for (const body of [
    curveProvider.replace('suite.curve ?','other.curve ?'),
    curveProvider.replace('namedCurve:suite.curve','namedCurve:other.curve'),
    curveProvider.replace('namedCurve:suite.curve','namedCurve:compute(suite.curve)'),
    curveProvider.replace('namedCurve:suite.curve','namedCurve:suite.curve,extra:true'),
    curveProvider.replace(' : {};',' : {namedCurve:"prime256v1"};'),
    curveProvider.replace('const options','let options'),
    curveProvider.replace('suite.type, options','suite.type, options, options'),
    curveProvider.replace('generateKeyPairSync','createHash'),
    curveProvider.replace('return c.generateKeyPairSync','unknown(suite); return c.generateKeyPairSync')
  ]) {
    const op = scan(curveTable + purposeHelper + body);
    assert.equal(op.algorithm, null, body);
    assert.equal(op.possibleAlgorithms, undefined, body);
  }
});

test('closed suite providers accept bounded right shifts of earlier BigInt constants', () => {
  const prefix = "const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n; " +
    "const half = order >> 1n; const quarter = half >> 1n; ";
  const operations = scanMethods(prefix + sharedMethods);
  assert.equal(operations.length, 2);
  assert.deepEqual(operations.map(op => op.possibleAlgorithms), [['Ed25519','ML-DSA'], ['ML-KEM']]);
  assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithmsIncomplete === true));
  const curve = scan(curveTable + purposeHelper + prefix + curveProvider);
  assert.equal(curve.algorithm, null);
  assert.deepEqual(curve.possibleAlgorithms, ['Ed25519','ML-DSA','ML-KEM','P-256']);
  assert.equal(curve.possibleAlgorithmsIncomplete, true);
});

test('BigInt declaration allowance rejects unknown operands, coercion, unsafe shifts and effects', () => {
  for (const prefix of [
    'const order = 5; const half = order >> 1n; ',
    'const order = 5n; const half = order >> 1; ',
    'const order = 5n; const half = order << 1n; ',
    'const order = 5n; const half = order >> -1n; ',
    'const order = 5n; const half = order >> 65n; ',
    'const order = 5n; const half = order >> dynamic; ',
    'const order = 5n; const half = compute(order) >> 1n; ',
    'const order = 5n; const half = other >> 1n; ',
    'const half = order >> 1n; const order = 5n; ',
    'const order = 5n; const half = order >> (1n + 1n); ',
    'const order = 5n; const half = order >> 1n; unknown(suites); '
  ]) {
    const operations = scanMethods(prefix + sharedMethods);
    assert.equal(operations.length, 2, prefix);
    assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithms === undefined), prefix);
  }
});

const keyGuard = "function requireKey(key,suite,role) { if (!(key instanceof c.KeyObject) || key.type !== role || " +
  "key.asymmetricKeyType !== suite.type || (suite.curve && key.asymmetricKeyDetails?.namedCurve !== suite.curve)) " +
  "throw new Error('mismatch'); } ";
const kemProvider = "export const provider = Object.freeze({ encapsulate(id,key) { const suite = pick(id,'kem'); " +
  "requireKey(key,suite,'public'); return c.encapsulate(key); }, decapsulate(id,key,data) { const suite = pick(id,'kem'); " +
  "requireKey(key,suite,'private'); return c.decapsulate(key,data); } });";

test('guarded native KEM methods preserve suite family candidates without claiming key provenance', () => {
  const operations = scanMethods(keyGuard + kemProvider);
  assert.equal(operations.length, 2);
  assert.deepEqual(operations.map(op => op.possibleAlgorithms), [['ML-KEM'], ['ML-KEM']]);
  assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithmsIncomplete === true));
});

test('KEM guard recognition rejects weakened checks, role mismatches and escaped records', () => {
  for (const body of [
    keyGuard.replace('!== role','=== role') + kemProvider,
    keyGuard.replace('c.KeyObject','OtherKey') + kemProvider,
    keyGuard.replace('suite.type','suite.purpose') + kemProvider,
    keyGuard.replace('throw new Error','return new Error') + kemProvider,
    keyGuard.replace('suite.curve &&','suite.curve ||') + kemProvider,
    keyGuard + kemProvider.replace("'public'", "'private'"),
    keyGuard + kemProvider.replace("pick(id,'kem')", "pick(id,'signature')"),
    keyGuard + kemProvider.replace('requireKey(key,suite,','requireKey(other,suite,'),
    keyGuard + kemProvider.replace('return c.encapsulate(key);','unknown(suite); return c.encapsulate(key);'),
    keyGuard + kemProvider.replace('return c.decapsulate(key,data);','return c.decapsulate(key,key);'),
    keyGuard + kemProvider + ' unknown(requireKey);'
  ]) {
    const operations = scanMethods(body);
    assert.equal(operations.length, 2, body);
    assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithms === undefined), body);
  }
});

const bytesGuard = "function requireBytes(value) { if (!Buffer.isBuffer(value) && !(value instanceof Uint8Array)) throw new TypeError('bytes'); } ";
const availableKem = kemProvider.replace("return c.encapsulate(key);",
  "if (typeof c.encapsulate !== 'function') throw new Error('unavailable'); return c.encapsulate(key);")
  .replace("return c.decapsulate(key,data);",
    "requireBytes(data); if (typeof c.decapsulate !== 'function') throw new Error('unavailable'); return c.decapsulate(key,data);");

test('guarded KEM methods admit native availability and byte-validation checks', () => {
  const operations = scanMethods(keyGuard + bytesGuard + availableKem);
  assert.equal(operations.length, 2);
  assert.deepEqual(operations.map(op => op.possibleAlgorithms), [['ML-KEM'], ['ML-KEM']]);
  assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithmsIncomplete === true));
});

test('KEM byte and availability checks reject incorrect guards or data references', () => {
  for (const body of [
    keyGuard + bytesGuard.replace('&&', '||') + availableKem,
    keyGuard + bytesGuard.replace('Uint8Array', 'OtherBytes') + availableKem,
    keyGuard + bytesGuard + availableKem.replace('typeof c.encapsulate', 'typeof c.decapsulate'),
    keyGuard + bytesGuard + availableKem.replace('requireBytes(data)', 'requireBytes(key)'),
    keyGuard + bytesGuard + availableKem.replace('!== \'function\'', '=== \'function\''),
    keyGuard + bytesGuard + availableKem.replace("throw new Error('unavailable')", "return false"),
    keyGuard + bytesGuard + availableKem.replace('requireBytes(data);', 'unknown(suite);')
  ]) {
    const operations = scanMethods(body);
    assert.equal(operations.length, 2, body);
    assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithms === undefined), body);
  }
});

const signatureSiblingProvider = availableKem.replace('Object.freeze({', "Object.freeze({ sign(id,key,message,context) { " +
  "const suite = pick(id,'signature'); requireKey(key,suite,'private'); " +
  "if (suite.type === 'ec') return c.sign(suite.digest,message,key); " +
  "return c.sign(suite.digest,message,signatureKey(suite,key,context)); },");
const signatureKeyHelper = "function signatureKey(suite,key,context) { if (suite.type !== 'ml-dsa-65') throw new Error('context'); return {key,context}; } ";

test('read-only signature siblings no longer suppress guarded KEM candidates', () => {
  const operations = scanMethods(keyGuard + bytesGuard + signatureKeyHelper + signatureSiblingProvider);
  const kem = operations.filter(op => ['encapsulate','decapsulate'].includes(op.method));
  const signature = operations.filter(op => op.method === 'sign');
  assert.equal(kem.length, 2);
  assert.equal(signature.length, 2);
  assert.deepEqual(kem.map(op => op.possibleAlgorithms), [['ML-KEM'], ['ML-KEM']]);
  assert.ok(kem.every(op => op.algorithm === null && op.possibleAlgorithmsIncomplete === true));
  assert.ok(signature.every(op => op.algorithm === null && op.possibleAlgorithms === undefined));
});

test('signature sibling isolation rejects record mutation, escape and helper reassignment', () => {
  for (const body of [
    keyGuard + bytesGuard + signatureKeyHelper.replace('return {key,context};', 'return suite;') + signatureSiblingProvider,
    keyGuard + bytesGuard + signatureKeyHelper + signatureSiblingProvider.replace("if (suite.type === 'ec')", "if (suite.type = 'ec')"),
    keyGuard + bytesGuard + signatureKeyHelper + signatureSiblingProvider.replace('signatureKey(suite,key,context)', 'unknown(suite,key,context)'),
    keyGuard + bytesGuard + signatureKeyHelper + signatureSiblingProvider + ' signatureKey = other;',
    keyGuard + bytesGuard + signatureKeyHelper + signatureSiblingProvider.replace("requireKey(key,suite,'private');", "requireKey(key,suite,'public');")
  ]) {
    const kem = scanMethods(body).filter(op => ['encapsulate','decapsulate'].includes(op.method));
    assert.equal(kem.length, 2, body);
    assert.ok(kem.every(op => op.algorithm === null && op.possibleAlgorithms === undefined), body);
  }
});

const branchKeyHelper = "function signatureKey(suite,key,context) { if (context === undefined) return key; " +
  "if (suite.type !== 'ml-dsa-65') throw new Error('context'); return {key,context}; } ";
const signatureBranches = "export const provider = Object.freeze({ " +
  "sign(id,key,message,context) { const suite = pick(id,'signature'); requireKey(key,suite,'private'); requireBytes(message); " +
  "if (suite.type === 'ec') return c.sign(suite.digest,message,key); return c.sign(suite.digest,message,signatureKey(suite,key,context)); }, " +
  "verify(id,key,message,signature,context) { const suite = pick(id,'signature'); requireKey(key,suite,'public'); requireBytes(message); requireBytes(signature); " +
  "if (suite.type === 'ec') return c.verify(suite.digest,message,key,signature); return c.verify(suite.digest,message,signatureKey(suite,key,context),signature); } });";

function scanSignatureBranches(body, table = curveTable) {
  const result = analyzeSource('signature-branches.mjs', "import * as c from 'node:crypto';\n" +
    table + purposeHelper + keyGuard + bytesGuard + body);
  assert.equal(result.status, 'parsed');
  assert.equal(result.operations.length, 4);
  return result.operations;
}

test('guarded signature branches separate EC from null-digest native family candidates', () => {
  const operations = scanSignatureBranches(branchKeyHelper + signatureBranches);
  assert.deepEqual(operations.map(op => op.possibleAlgorithms), [
    ['P-256'], ['Ed25519','ML-DSA'], ['P-256'], ['Ed25519','ML-DSA']
  ]);
  assert.ok(operations.every(op => op.algorithm === null && op.possibleAlgorithmsIncomplete === true));
});

test('signature candidates reject different keys, helper substitution and unchecked flow', () => {
  for (const body of [
    branchKeyHelper + signatureBranches.replace('suite.digest,message,key','suite.digest,message,other'),
    branchKeyHelper.replace('return key;', 'return other;') + signatureBranches,
    branchKeyHelper.replace('return {key,context};', 'return {key:other,context};') + signatureBranches,
    branchKeyHelper + signatureBranches.replace('requireBytes(message); ', ''),
    branchKeyHelper + signatureBranches.replace('if (suite.type === \'ec\')', 'if (suite.type !== \'ec\')'),
    branchKeyHelper + signatureBranches.replace('signatureKey(suite,key,context)', 'signatureKey(suite,other,context)')
  ]) {
    const operations = scanSignatureBranches(body);
    assert.ok(operations.slice(0,2).every(op => op.algorithm === null && op.possibleAlgorithms === undefined), body);
  }
});

const unfilteredCurveHelper = "function pick(id) { const suite = suites.get(id); if (!suite) throw new Error('unsupported'); return suite; } ";
const unfilteredCurveTable = "const suites = new Map([['a',{type:'ed25519',digest:null}],['b',{type:'ec',curve:'prime256v1',digest:'sha256'}],['c',{type:'ml-kem-768'}]]);";

test('native generation correlates curve options even without a purpose filter in JS and TS', () => {
  for (const file of ['unfiltered.mjs', 'unfiltered.ts']) {
    const helper = file.endsWith('.ts') ? unfilteredCurveHelper.replace('pick(id)', 'pick(id: string)') : unfilteredCurveHelper;
    const provider = file.endsWith('.ts') ? curveProvider.replace('generate(id)', 'generate(id: string)') : curveProvider;
    const result = analyzeSource(file, "import * as c from 'node:crypto';\n" + unfilteredCurveTable + helper + provider);
    assert.equal(result.status, 'parsed');
    assert.equal(result.operations.length, 1);
    const op = result.operations[0];
    assert.equal(op.algorithm, null);
    assert.deepEqual(op.possibleAlgorithms, ['Ed25519','ML-KEM','P-256']);
    assert.equal(op.possibleAlgorithmsIncomplete, true);
  }
});

test('unfiltered native generation rejects uncorrelated and invalid type-curve pairs', () => {
  for (const entry of [
    "{type:'prime256v1'}",
    "{type:'ec',curve:'unsupported-curve'}",
    "{type:'ec'}",
    "{type:'ed25519',curve:'prime256v1'}",
    "{type:'md5'}",
    "{type:'ec',curve:null}"
  ]) {
    const table = "const suites = new Map([['a',{type:'ml-kem-768'}],['b'," + entry + "]]);";
    const op = scan(table + unfilteredCurveHelper + curveProvider);
    assert.equal(op.algorithm, null, entry);
    assert.deepEqual(op.possibleAlgorithms, ['ML-KEM'], entry);
    assert.equal(op.possibleAlgorithmsIncomplete, true, entry);
  }
});

test('unfiltered native curve recognition still rejects escaped or mutated records', () => {
  for (const body of [
    curveProvider.replace('return c.generateKeyPairSync', 'unknown(suite); return c.generateKeyPairSync'),
    curveProvider.replace('return c.generateKeyPairSync', "suite.curve = 'prime256v1'; return c.generateKeyPairSync"),
    curveProvider + ' unknown(suites);'
  ]) {
    const op = scan(unfilteredCurveTable + unfilteredCurveHelper + body);
    assert.equal(op.algorithm, null, body);
    assert.equal(op.possibleAlgorithms, undefined, body);
  }
});
