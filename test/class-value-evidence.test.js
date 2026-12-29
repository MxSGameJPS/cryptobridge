import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyzeSource, createSourceResolver } from '../packages/scanner/semantic.js';
import { toCbom } from '../packages/reports/cbom.js';
import { migrationWorklist } from '../packages/migration/evidence.js';

const prefix = "import {createHash as H} from 'node:crypto';\n";
const base = "class Base { name(){return 'sha256'} }\n";
const own = "class Item { name(){return 'sha512'} run(){return H(this.name())} }\n";
const derived = "class Item extends Base { name(){return 'sha512'} run(){return H(this.name())} }\n";
const invoke = 'new Item().run();';
const operations = source => analyzeSource('a.mjs', prefix + source).operations;

test('bounded class dispatch resolves a literal own, overridden or inherited digest', () => {
  for (const [source, expected] of [
    [own + invoke, 'SHA-512'],
    [base + derived + invoke, 'SHA-512'],
    [base + "class Item extends Base { run(){return H(this.name())} }\n" + invoke, 'SHA-256'],
    ["class Item { name(){return 'md5'} run(){return H(this.name())} }\n" + invoke, 'MD5']
  ]) {
    const result = operations(source);
    assert.equal(result.length, 1, source);
    assert.equal(result[0].algorithm, expected, source);
    assert.equal(result[0].method, 'createHash');
    assert.equal(result[0].confidence, 'static-call');
  }
});

test('class dispatch remains unresolved for open or mutable receiver patterns', () => {
  for (const source of [
    'export ' + own + invoke,
    own + 'export {Item};' + invoke,
    own + 'const instance = new Item(); escape(instance); instance.run();',
    own + 'new Item().run(); new Item().other();',
    own + 'Item.prototype.name = () => "md5";' + invoke,
    own + 'escape(Item);' + invoke,
    own + 'eval(source);' + invoke,
    own + 'if (condition) ' + invoke,
    own + 'new Item().run.call(other);',
    own + 'new Item(1).run();',
    own + 'new Item().run(1);',
    own + 'new Item()?.run();',
    own + 'class Other extends Item {} new Other().run();',
    base + derived + 'escape(Base);' + invoke,
    'export ' + base + derived + invoke,
    base + derived + 'class Other extends Base {}' + invoke,
    "class Base { constructor(){this.name=()=> 'md5'} name(){return 'sha256'} }\n" + derived + invoke,
    "class Item { name=()=> 'sha512'; run(){return H(this.name())} }\n" + invoke,
    "class Item { get name(){return ()=> 'sha512'} run(){return H(this.name())} }\n" + invoke,
    "class Item { ['name'](){return 'sha512'} run(){return H(this.name())} }\n" + invoke,
    "class Item { name(){return 'sha512'} name(){return 'md5'} run(){return H(this.name())} }\n" + invoke,
    "class Item { name(){return dynamic} run(){return H(this.name())} }\n" + invoke,
    "class Item { name(){return 'sha512'} run(){return H(this.name())} other(){return this} }\n" + invoke
  ]) {
    const result = operations(source);
    assert.equal(result.length, 1, source);
    assert.equal(result[0].algorithm, null, source);
  }
});

test('resolved class digest is retained by CBOM and Migration and blocked by Guardian', async () => {
  const source = "class Item { name(){return 'md5'} run(){return H(this.name())} }\n" + invoke;
  const result = operations(source);
  const report = { schemaVersion: '1.1', findings: [], operations: result };
  assert.ok(toCbom(report).components.some(item => item.name === 'MD5'));
  assert.ok(migrationWorklist(report).operations.some(item => item.algorithm === 'MD5'));
  const root = await mkdtemp(join(tmpdir(), 'cb-class-'));
  const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
  const policy = fileURLToPath(new URL('../policies/example.json', import.meta.url));
  try {
    await writeFile(join(root, 'package.json'), JSON.stringify({name:'class-fixture',version:'1.0.0',private:true}));
    await writeFile(join(root, 'a.mjs'), prefix + source);
    const child = spawnSync(process.execPath, [cli, 'check', root, '--policy', policy], {encoding:'utf8',timeout:30000});
    assert.equal(child.error, undefined);
    assert.equal(child.status, 1, child.stderr);
    assert.equal(JSON.parse(child.stdout).blockedOperations[0].algorithm, 'MD5');
  } finally {
    await rm(root, {recursive:true,force:true});
  }
});


test('closed class dispatch supports repeated direct calls and local const instances', () => {
  for (const source of [
    own + 'new Item().run(); new Item().run();',
    own + 'const instance = new Item(); instance.run();',
    own + 'const instance = new Item(); instance.run(); instance.run();',
    own + 'const first = new Item(); const second = new Item(); first.run(); second.run();',
    own + 'const instance = new Item(); new Item().run(); instance.run();',
    own + 'new Item().run();'.repeat(32),
    own + 'const instance = new Item();' + 'instance.run();'.repeat(32)
  ]) {
    const result = operations(source);
    assert.equal(result.length, 1, source);
    assert.equal(result[0].algorithm, 'SHA-512', source);
  }
});

test('closed class dispatch rejects escaped instances, unsupported uses and exhausted call budgets', () => {
  for (const source of [
    own + 'let instance = new Item(); instance.run();',
    own + 'export const instance = new Item(); instance.run();',
    own + 'const instance = new Item(); export {instance}; instance.run();',
    own + 'const instance = new Item(); instance.name = () => "md5"; instance.run();',
    own + 'const instance = new Item(); Object.setPrototypeOf(instance, other); instance.run();',
    own + 'const instance = new Item(); const alias = instance; escape(alias); alias.run();',
    own + 'const instance = new Item(); const fn = instance.run; fn();',
    own + 'const instance = new Item(); if (condition) instance.run();',
    own + 'const instance = new Item(); instance?.run();',
    own + 'const instance = new Item(); instance.run.call(other);',
    own + 'instance.run(); const instance = new Item();',
    own + 'const instance = new Item(), other = new Item(); instance.run(); other.run();',
    own + 'const instance = new Item(); instance.run(); instance.name();',
    own + 'const instance = new Item(); function run(){ instance.run(); } run();',
    own + 'new Item().run();'.repeat(33),
    own + 'const instance = new Item();' + 'instance.run();'.repeat(33),
    own + 'const first = new Item(); const second = new Item();' +
      'first.run();'.repeat(16) + 'second.run();'.repeat(17),
    own + 'const unused = new Item(); new Item().run();'
  ]) {
    const result = operations(source);
    assert.equal(result.length, 1, source);
    assert.equal(result[0].algorithm, null, source);
  }
});

test('closed inheritance walks up to four local ancestors with nearest override precedence', () => {
  const leaf = 'class Item extends Middle { run(){return H(this.name())} }\n';
  const chain = base + "class Middle extends Base { name(){return 'sha384'} }\n";
  const four = base + 'class A extends Base {}\nclass B extends A {}\nclass Middle extends B {}\n';
  const five = base + 'class A extends Base {}\nclass B extends A {}\nclass C extends B {}\nclass Middle extends C {}\n';
  for (const [source, expected] of [
    [chain + leaf + invoke, 'SHA-384'],
    [chain + "class Item extends Middle { name(){return 'sha512'} run(){return H(this.name())} }\n" + invoke, 'SHA-512'],
    [four + leaf + invoke, 'SHA-256'],
    [four + leaf + 'const item = new Item(); item.run(); item.run();', 'SHA-256'],
    [five + leaf + invoke, null],
    [chain + leaf + 'escape(Middle);' + invoke, null],
    [chain + leaf + 'class Other extends Middle {}' + invoke, null],
    [chain + leaf + 'Base.prototype.name = () => "md5";' + invoke, null],
    ['export ' + chain + leaf + invoke, null],
    [base + 'class Middle extends Base { get name(){return ()=>"md5"} }\n' + leaf + invoke, null],
    [base + 'class Middle extends Base { constructor(){super()} }\n' + leaf + invoke, null]
  ]) {
    const result = operations(source);
    assert.equal(result.length, 1, source);
    assert.equal(result[0].algorithm, expected, source);
  }
});


const constructorClass = field => 'class Item { ' + field + '; constructor(value){this.' + field +
  '=value} run(){return H(this.' + field + ')} }\n';
const constructed = constructorClass('#algorithm');

test('closed constructor values resolve declared public and private fields and literal getter returns', () => {
  const getter = "class Item { #algorithm; constructor(value){this.#algorithm=value} " +
    "name(){return this.#algorithm} run(){return H(this.name())} }\n";
  for (const [source, expected] of [
    [constructed + "new Item('sha384').run();", 'SHA-384'],
    [constructorClass('algorithm') + "new Item('sha512').run();", 'SHA-512'],
    [getter + "new Item('sha256').run();", 'SHA-256'],
    [constructed + "const item = new Item('sha384'); item.run(); item.run();", 'SHA-384'],
    [constructed + "new Item('sha384').run(); new Item('sha384').run();", 'SHA-384'],
    [constructed + "const a = new Item('md5'); const b = new Item('md5'); a.run(); b.run();", 'MD5']
  ]) {
    const result = operations(source);
    assert.equal(result.length, 1, source);
    assert.equal(result[0].algorithm, expected, source);
  }
  const typed = "class Item { #algorithm: string; constructor(value: string){this.#algorithm=value} " +
    "run(){return H(this.#algorithm)} }\nnew Item('sha384').run();";
  assert.equal(analyzeSource('a.ts', prefix + typed).operations[0].algorithm, 'SHA-384');
});

test('constructor alternatives preserve uncertainty and do not invent a definite digest', () => {
  for (const [values, expected, incomplete] of [
    [["sha384", "sha512"], ["SHA-384", "SHA-512"], false],
    [["md5", "sha384"], ["MD5", "SHA-384"], false],
    [["sha384", "custom-unknown"], ["SHA-384"], true]
  ]) {
    const result = operations(constructed + values.map(value => 'new Item(' + JSON.stringify(value) + ').run();').join(''));
    assert.equal(result.length, 1);
    assert.equal(result[0].algorithm, null);
    assert.deepEqual(result[0].possibleAlgorithms, expected);
    assert.equal(result[0].possibleAlgorithmsIncomplete, incomplete);
    const worklist = migrationWorklist({operations:result});
    assert.deepEqual(worklist.operations[0].possibleAlgorithms, expected);
    assert.equal(worklist.operations[0].approvalRequired, true);
  }
});

test('constructor inference declines mutable fields, arbitrary code, dynamic arguments and open references', () => {
  for (const source of [
    constructed + "new Item(dynamic).run();",
    constructed + "new Item('sha384').run(); new Item(dynamic).run();",
    constructed + "new Item('sha256').run(); new Item('sha384').run(); new Item('sha512').run();",
    constructed + "new Item().run();",
    constructed + "new Item(...args).run();",
    constructed + "new Item('sha384', 'md5').run();",
    constructed + "const item = new Item('sha384'); escape(item); item.run();",
    constructorClass('algorithm') + "const item = new Item('sha384'); item.algorithm='md5'; item.run();",
    'export ' + constructed + "new Item('sha384').run();",
    constructed + "new Item('sha384').run();".repeat(33),
    "class Item { constructor(value){this.algorithm=value} run(){return H(this.algorithm)} } new Item('sha384').run();",
    "class Item { algorithm='sha256'; constructor(value){this.algorithm=value} run(){return H(this.algorithm)} } new Item('sha384').run();",
    "class Item { #algorithm; constructor(value='sha384'){this.#algorithm=value} run(){return H(this.#algorithm)} } new Item('sha384').run();",
    "class Item { #algorithm; constructor(value){this.#algorithm=value; sideEffect(this)} run(){return H(this.#algorithm)} } new Item('sha384').run();",
    "class Item { #algorithm; constructor(value){this.#algorithm=other} run(){return H(this.#algorithm)} } new Item('sha384').run();",
    "class Item { #algorithm; constructor(value){this.#algorithm=value} change(){this.#algorithm='md5'} run(){return H(this.#algorithm)} } new Item('sha384').run();",
    "class Base {} class Item extends Base { #algorithm; constructor(value){super();this.#algorithm=value} run(){return H(this.#algorithm)} } new Item('sha384').run();",
    "class Item { #algorithm; constructor(value){this.#algorithm=value} get name(){return this.#algorithm} run(){return H(this.name)} } new Item('sha384').run();"
  ]) {
    const result = operations(source);
    assert.equal(result.length, 1, source);
    assert.equal(result[0].algorithm, null, source);
    assert.equal(result[0].possibleAlgorithms, undefined, source);
  }
});


const multiConstructor = "class Item { #algorithm; #label; constructor(label, algorithm){" +
  "this.#algorithm=algorithm;this.#label=label} run(){return H(this.#algorithm)} }\n";

test('constructor flow maps multiple parameters to declared fields by symbol rather than assignment order', () => {
  for (const [source, expected] of [
    [multiConstructor + "new Item('service','sha384').run();", 'SHA-384'],
    [multiConstructor + "new Item(42,'sha512').run();", 'SHA-512'],
    [multiConstructor + "new Item(true,'sha256').run();", 'SHA-256'],
    [multiConstructor + "new Item(null,'md5').run();", 'MD5'],
    [multiConstructor + "const a=new Item('a','sha384');const b=new Item('b','sha384');a.run();b.run();", 'SHA-384'],
    ["class Item { algorithm; label; constructor(a,b){this.label=b;this.algorithm=a} " +
      "name(){return this.algorithm} run(){return H(this.name())} } new Item('sha512','service').run();", 'SHA-512']
  ]) {
    const result = operations(source);
    assert.equal(result.length, 1, source);
    assert.equal(result[0].algorithm, expected, source);
  }
  const typed = "class Item { #algorithm: string; count: number; constructor(n:number,a:string){" +
    "this.count=n;this.#algorithm=a} run(){return H(this.#algorithm)} } new Item(5,'sha384').run();";
  assert.equal(analyzeSource('a.ts',prefix+typed).operations[0].algorithm,'SHA-384');
  const candidates = operations(multiConstructor + "new Item('a','md5').run();new Item('b','sha384').run();");
  assert.equal(candidates[0].algorithm, null);
  assert.deepEqual(candidates[0].possibleAlgorithms, ['MD5','SHA-384']);
});

test('multi-parameter constructor rejects duplicate writes, unused parameters and side-effectful arguments', () => {
  for (const source of [
    multiConstructor + "new Item(dynamic,'sha384').run();",
    multiConstructor + "new Item(getLabel(),'sha384').run();",
    multiConstructor + "new Item('label',dynamic).run();",
    multiConstructor + "new Item('label',42).run();",
    multiConstructor + "new Item(...args,'sha384').run();",
    multiConstructor + "new Item({},'sha384').run();",
    multiConstructor + "new Item('label','sha384',true).run();",
    multiConstructor + "new Item('sha384').run();",
    multiConstructor + "const i=new Item('a','sha384');escape(i);i.run();",
    "class Item { a;b; constructor(a,b){this.a=a;this.a=b} run(){return H(this.a)} } new Item('sha384','md5').run();",
    "class Item { a;b; constructor(a,b){this.a=a;this.b=a} run(){return H(this.a)} } new Item('sha384','md5').run();",
    "class Item { a;b; constructor(a,b){this.a=a;this.b=other} run(){return H(this.a)} } new Item('sha384','md5').run();",
    "class Item { a;b; constructor(a,b){this.a=a;this.b=b;escape(this)} run(){return H(this.a)} } new Item('sha384','md5').run();",
    "class Item { a;b='x'; constructor(a,b){this.a=a;this.b=b} run(){return H(this.a)} } new Item('sha384','md5').run();",
    "class Item { a; constructor(a,b){this.a=a} run(){return H(this.a)} } new Item('sha384','md5').run();",
    "class Item { a;b; constructor(a,b='x'){this.a=a;this.b=b} run(){return H(this.a)} } new Item('sha384','md5').run();"
  ]) {
    const result = operations(source);
    assert.equal(result.length, 1, source);
    assert.equal(result[0].algorithm, null, source);
    assert.equal(result[0].possibleAlgorithms, undefined, source);
  }
});

test('constructor parameter budget admits eight fields and rejects nine', () => {
  for (const count of [8,9]) {
    const names = Array.from({length:count},(_,i)=>'p'+i);
    const source = 'class Item {' + names.map(n=>'#'+n+';').join('') +
      'constructor('+names.join(',')+'){'+names.map(n=>'this.#'+n+'='+n+';').join('')+
      '} run(){return H(this.#p0)} } new Item('+names.map((_,i)=>i===0?"'sha384'":"0").join(',')+').run();';
    const result = operations(source);
    assert.equal(result.length,1);
    assert.equal(result[0].algorithm,count===8?'SHA-384':null);
  }
});


test('constructor string flow resolves ordered module constants and bounded aliases', () => {
  const cases = [
    "const ALG='sha384';"+constructed+"new Item(ALG).run();",
    constructed+"const ALG='sha384';const ALIAS=ALG;new Item(ALIAS).run();",
    "export const ALG='sha384';"+constructed+"new Item(ALG).run();",
    "const LABEL='service';const ALG='sha384';"+multiConstructor+"new Item(LABEL,ALG).run();",
    "const A='sha384';const B=A;"+constructed+"const i=new Item(B);i.run();i.run();"
  ];
  for (const source of cases) {
    const result = operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,'SHA-384',source);
    assert.equal(result[0].valueSources,undefined,source);
  }
  for (const count of [8,9]) {
    const aliases = Array.from({length:count},(_,i)=>'const a'+i+'='+(i?'a'+(i-1):"'sha384'")+';').join('');
    const result = operations(aliases+constructed+'new Item(a'+(count-1)+').run();');
    assert.equal(result[0].algorithm,count===8?'SHA-384':null);
  }
});

test('constructor imports preserve literal provenance through aliases and named reexports', () => {
  const files = new Map([
    ['config.js',"export const DIGEST='sha384';export const OTHER='md5';"],
    ['bridge.js',"export { DIGEST as SELECTED } from './config.js';"],
    ['a.mjs',prefix+"import { SELECTED as ALG } from './bridge.js';const alias=ALG;"+
      constructed+"new Item(alias).run();"]
  ]);
  const result = analyzeSource('a.mjs',files.get('a.mjs'),createSourceResolver(files)).operations;
  assert.equal(result.length,1);
  assert.equal(result[0].algorithm,'SHA-384');
  assert.deepEqual(result[0].valueSources,['bridge.js','config.js']);
  files.set('a.mjs',prefix+"import { DIGEST, OTHER } from './config.js';"+constructed+
    "new Item(DIGEST).run();new Item(OTHER).run();");
  const candidates = analyzeSource('a.mjs',files.get('a.mjs'),createSourceResolver(files)).operations[0];
  assert.equal(candidates.algorithm,null);
  assert.deepEqual(candidates.possibleAlgorithms,['MD5','SHA-384']);
  assert.deepEqual(candidates.valueSources,['config.js']);
  files.set('config.js',"export const DIGEST='sha512';export const OTHER='md5';");
  const refreshed = analyzeSource('a.mjs',files.get('a.mjs'),createSourceResolver(files)).operations[0];
  assert.deepEqual(refreshed.possibleAlgorithms,['MD5','SHA-512']);
});

test('constructor constants decline mutable, late, computed and unsupported import values; follow unique extensionless imports', () => {
  for (const source of [
    "let ALG='sha384';"+constructed+"new Item(ALG).run();",
    "var ALG='sha384';"+constructed+"new Item(ALG).run();",
    constructed+"new Item(ALG).run();const ALG='sha384';",
    "const ALG=OTHER;const OTHER='sha384';"+constructed+"new Item(ALG).run();",
    "const ALG='sha'+'384';"+constructed+"new Item(ALG).run();",
    "const ALG=choose();"+constructed+"new Item(ALG).run();",
    "const ALG={name:'sha384'};"+constructed+"new Item(ALG.name).run();",
    "const ALG='sha384';"+constructed+"new Item(ALG).run();new Item(dynamic).run();",
    "const ALG='sha384';"+constructed+"eval(code);new Item(ALG).run();"
  ]) {
    const result = operations(source)[0];
    assert.equal(result.algorithm,null,source);
    assert.equal(result.possibleAlgorithms,undefined,source);
    assert.equal(result.valueSources,undefined,source);
  }
  for (const [specifier, config] of [
    ['./config.js',"export let ALG='sha384';"],
    ['./config.js',"export const ALG='sha'+'384';"],
    ['./config.js',"export const ALG=choose();"],
    ['./config',"export const ALG='sha384';"],
    ['./missing.js',"export const ALG='sha384';"],
    ['../config.js',"export const ALG='sha384';"]
  ]) {
    const source=prefix+"import { ALG } from "+JSON.stringify(specifier)+";"+constructed+"new Item(ALG).run();";
    const files=new Map([['a.mjs',source],['config.js',config]]);
    const result=analyzeSource('a.mjs',source,createSourceResolver(files)).operations[0];
    assert.equal(result.algorithm,specifier === './config' ? 'SHA-384' : null,specifier+config);
    assert.deepEqual(result.valueSources,specifier === './config' ? ['config.js'] : undefined);
  }
});


const publicBase = "class Base { algorithm; constructor(value){this.algorithm=value} }\n";
const privateBase = "class Base { #algorithm; constructor(value){this.#algorithm=value} name(){return this.#algorithm} }\n";
const inheritedRun = "run(){return H(this.algorithm)}";
const inheritedReaderRun = "run(){return H(this.name())}";

test('constructor inheritance resolves implicit and explicit forwarding through closed local classes', () => {
  for (const [source, expected] of [
    [publicBase+"class Item extends Base {"+inheritedRun+"} new Item('sha384').run();",'SHA-384'],
    [publicBase+"class Item extends Base {constructor(a){super(a)} "+inheritedRun+"} new Item('sha512').run();",'SHA-512'],
    [privateBase+"class Item extends Base {"+inheritedReaderRun+"} new Item('sha256').run();",'SHA-256'],
    [privateBase+"class Middle extends Base {constructor(x){super(x)}} class Item extends Middle {"+inheritedReaderRun+
      "} const i=new Item('md5');i.run();i.run();",'MD5'],
    [publicBase+"class A extends Base {} class B extends A {} class C extends B {} class Item extends C {"+
      inheritedRun+"} new Item('sha384').run();",'SHA-384'],
    ["class Base { algorithm; label; constructor(a,b){this.label=b;this.algorithm=a} } "+
      "class Middle extends Base {constructor(label,digest){super(digest,label)}} "+
      "class Item extends Middle {constructor(digest,label){super(label,digest)} "+inheritedRun+
      "} new Item('sha512',true).run();",'SHA-512'],
    ["class Base { algorithm; label; constructor(a,b){this.label=b;this.algorithm=a} } "+
      "class Item extends Base {constructor(label,digest){super(digest,label)} "+inheritedRun+
      "} new Item('service','sha384').run();",'SHA-384'],
    [publicBase+"class Item extends Base {name(){return this.algorithm} "+inheritedReaderRun+
      "} new Item('sha384').run();",'SHA-384']
  ]) {
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,expected,source);
  }
  const typed="class Base { algorithm:string; constructor(value:string){this.algorithm=value} } "+
    "class Item extends Base { constructor(a:string){super(a)} "+inheritedRun+"} new Item('sha384').run();";
  assert.equal(analyzeSource('a.ts',prefix+typed).operations[0].algorithm,'SHA-384');
});

test('inherited constructors preserve imported candidate provenance across parameter permutations', () => {
  const source=prefix+"import { FIRST, SECOND } from './config.js';"+
    "class Base { #algorithm; label; constructor(a,b){this.#algorithm=a;this.label=b} name(){return this.#algorithm} } "+
    "class Item extends Base {constructor(label,digest){super(digest,label)} "+inheritedReaderRun+
    "} const a=new Item('a',FIRST);const b=new Item('b',SECOND);a.run();b.run();";
  const sources=new Map([['a.mjs',source],['config.js',"export const FIRST='md5';export const SECOND='sha384';"]]);
  const result=analyzeSource('a.mjs',source,createSourceResolver(sources)).operations;
  assert.equal(result.length,1);
  assert.equal(result[0].algorithm,null);
  assert.deepEqual(result[0].possibleAlgorithms,['MD5','SHA-384']);
  assert.equal(result[0].possibleAlgorithmsIncomplete,false);
  assert.deepEqual(result[0].valueSources,['config.js']);
  assert.deepEqual(migrationWorklist({operations:result}).operations[0].possibleAlgorithms,['MD5','SHA-384']);
});

test('inherited constructor inference declines open hierarchies, shadowing and non-forwarding constructors', () => {
  const leaf=body=>"class Item extends Base {"+body+" "+inheritedRun+"} new Item('sha384').run();";
  for (const source of [
    'export '+publicBase+leaf(''),
    publicBase+'export class Item extends Base {'+inheritedRun+"} new Item('sha384').run();",
    publicBase+'escape(Base);'+leaf(''),
    publicBase+'class Other extends Base {} '+leaf(''),
    publicBase+'Base.prototype.algorithm="md5";'+leaf(''),
    publicBase+leaf('algorithm;'),
    publicBase+leaf('algorithm="md5";'),
    publicBase+leaf("constructor(a){super('md5')}"),
    publicBase+leaf('constructor(a){super(a);escape(this)}'),
    publicBase+leaf('constructor(a){super(...a)}'),
    publicBase+leaf("constructor(a='md5'){super(a)}"),
    publicBase+leaf('constructor(a,b){super(a)}'),
    publicBase+leaf('constructor(a){super(other)}'),
    publicBase+leaf('constructor(a){if(flag)super(a)}'),
    publicBase+"class Item extends Base {"+inheritedRun+"} const i=new Item('sha384');i.algorithm='md5';i.run();",
    publicBase+"class Item extends Base {"+inheritedRun+"} new Item(dynamic).run();",
    publicBase+"class A extends Base {} class B extends A {} class C extends B {} class D extends C {} "+
      "class Item extends D {"+inheritedRun+"} new Item('sha384').run();",
    privateBase+"class Item extends Base {"+inheritedReaderRun+" name(){return 'md5'}} new Item('sha384').run();",
    privateBase+"class Item extends Base {run(){return H(this.#algorithm)}} new Item('sha384').run();",
    "class Base { a;b; constructor(a,b){this.a=a;this.b=b} } "+
      "class Item extends Base {constructor(a,b){super(a,a)} run(){return H(this.a)}} new Item('sha384','md5').run();",
    "class Base { algorithm; constructor(a){this.algorithm=a;escape(this)} } "+leaf(''),
    "class Base { algorithm; constructor(a){this.algorithm=a} run(){return 'md5'} } "+leaf('')
  ]) {
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,null,source);
    assert.equal(result[0].possibleAlgorithms,undefined,source);
    assert.equal(result[0].valueSources,undefined,source);
  }
});


test('closed instance aliases support ordered chains and branches without changing operation identity', () => {
  for (const source of [
    own + 'const i=new Item(); const a=i; a.run();',
    own + 'const i=new Item(); const a=i; const b=a; b.run();',
    own + 'const i=new Item(); const a=i; const b=i; a.run(); b.run(); i.run();',
    own + 'const i=new Item(); const a=i; a.run(); const b=a; b.run();',
    base + derived + 'const i=new Item(); const a=i; a.run();',
    own + 'const i=new Item(); const j=new Item(); const a=i; const b=j; a.run(); b.run();'
  ]) {
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,'SHA-512',source);
  }
  const typed="class Item { name(){return 'sha512'} run(){return H(this.name())} } "+
    "const i:Item=new Item();const alias:Item=i;alias.run();";
  // EN: Type annotations reference the class, so this remains outside the closed subset.
  // ES: Las anotaciones de tipo referencian la clase, por lo que quedan fuera del subconjunto cerrado.
  // PT: As anotações de tipo referenciam a classe, portanto ficam fora do subconjunto fechado.
  assert.equal(analyzeSource('a.ts',prefix+typed).operations[0].algorithm,null);
});

test('instance aliases preserve inherited constructor alternatives and imported source attribution', () => {
  const source=prefix+"import { A, B } from './config.js';"+
    privateBase+"class Item extends Base {constructor(x){super(x)} "+inheritedReaderRun+"} "+
    "const i=new Item(A);const a=i;const j=new Item(B);const b=j;const c=b;a.run();c.run();";
  const files=new Map([['a.mjs',source],['config.js',"export const A='md5';export const B='sha384';"]]);
  const result=analyzeSource('a.mjs',source,createSourceResolver(files)).operations;
  assert.equal(result.length,1);
  assert.equal(result[0].algorithm,null);
  assert.deepEqual(result[0].possibleAlgorithms,['MD5','SHA-384']);
  assert.deepEqual(result[0].valueSources,['config.js']);
  assert.deepEqual(migrationWorklist({operations:result}).operations[0].possibleAlgorithms,['MD5','SHA-384']);
});

test('closed alias analysis rejects all unsupported references and enforces total and depth budgets', () => {
  const initial='const i=new Item();';
  for (const suffix of [
    'let a=i;a.run();',
    'var a=i;a.run();',
    'export const a=i;a.run();',
    'const a=i;export {a};a.run();',
    'const a=i;a.run();escape(a);',
    'const a=i;a.name=()=> "md5";a.run();',
    'const a=i;Object.setPrototypeOf(a,other);a.run();',
    'const a=i;const b=a;escape(b);a.run();',
    'const a=i;const b=a;a.run();',
    'const a=i;const fn=a.run;fn();',
    'const a=i;const obj={a};a.run();',
    'const a=i;const arr=[a];a.run();',
    'const a=i;const b=a||other;b.run();',
    'const a=i;function f(){a.run()}f();',
    'const a=i;if(flag)a.run();',
    'const a=i;a?.run();',
    'const a=i;a.run.call(other);',
    'const a=i;a.run(1);',
    'const a=i,b=a;b.run();',
    'const a=i;a.run();i.name();',
    'const a=i;const b=a;b.run();eval(code);',
    'const a=i;a.run();a=other;'
  ]) {
    const result=operations(own+initial+suffix);
    assert.equal(result.length,1,suffix);
    assert.equal(result[0].algorithm,null,suffix);
  }
  for(const depth of [8,9]){
    const chain=Array.from({length:depth},(_,n)=>'const a'+n+'='+(n?'a'+(n-1):'i')+';').join('');
    const result=operations(own+initial+chain+'a'+(depth-1)+'.run();');
    assert.equal(result[0].algorithm,depth===8?'SHA-512':null);
  }
  for(const count of [32,33]){
    const branches=Array.from({length:count},(_,n)=>'const a'+n+'=i;a'+n+'.run();').join('');
    assert.equal(operations(own+initial+branches)[0].algorithm,count===32?'SHA-512':null);
  }
  const branches=Array.from({length:17},(_,n)=>'const a'+n+'=i;const b'+n+'=a'+n+';b'+n+'.run();').join('');
  assert.equal(operations(own+initial+branches)[0].algorithm,null);
  assert.equal(operations(own+initial+'const a=i;'+'a.run();'.repeat(33))[0].algorithm,null);
});


const parameterized = 'class Item { run(digest){return H(digest)} }\n';
const multiMethod = 'class Item { run(label,digest,count){return H(digest)} }\n';

test('closed method arguments resolve direct calls, local aliases and named parameter positions', () => {
  for (const [source, expected] of [
    [parameterized+"new Item().run('sha384');",'SHA-384'],
    [parameterized+"const i=new Item();const a=i;a.run('sha512');",'SHA-512'],
    [parameterized+"const i=new Item();i.run('sha384');i.run('sha384');",'SHA-384'],
    ["const ALG='sha256';"+parameterized+"new Item().run(ALG);",'SHA-256'],
    [multiMethod+"new Item().run('label','md5',42);",'MD5'],
    [multiMethod+"new Item().run(null,'sha512',true);",'SHA-512'],
    ["class Base {name(){return 'sha256'}} class Item extends Base {run(a){return H(a)}} "+
      "new Item().run('sha384');",'SHA-384']
  ]) {
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,expected,source);
    assert.equal(result[0].confidence,'static-call',source);
  }
  const typed="class Item {run(label:string,digest:string){return H(digest)}} "+
    "const item=new Item();item.run('label','sha512');";
  assert.equal(analyzeSource('a.ts',prefix+typed).operations[0].algorithm,'SHA-512');
  for (const count of [8,9]) {
    const names=Array.from({length:count},(_,i)=>'p'+i);
    const source='class Item {run('+names.join(',')+'){return H(p0)}} new Item().run('+
      names.map((_,i)=>i?"0":"'sha384'").join(',')+');';
    assert.equal(operations(source)[0].algorithm,count===8?'SHA-384':null);
  }
});

test('method argument candidates retain imported provenance and reach migration review', () => {
  const source=prefix+"import { A,B } from './config.js';"+parameterized+
    "const i=new Item();const alias=i;alias.run(A);i.run(B);";
  const files=new Map([['a.mjs',source],['config.js',"export const A='md5';export const B='sha384';"]]);
  const result=analyzeSource('a.mjs',source,createSourceResolver(files)).operations;
  assert.equal(result.length,1);
  assert.equal(result[0].algorithm,null);
  assert.deepEqual(result[0].possibleAlgorithms,['MD5','SHA-384']);
  assert.equal(result[0].possibleAlgorithmsIncomplete,false);
  assert.deepEqual(result[0].valueSources,['config.js']);
  assert.deepEqual(migrationWorklist({operations:result}).operations[0].possibleAlgorithms,['MD5','SHA-384']);
  const incomplete=operations(parameterized+"new Item().run('sha384');new Item().run('custom');")[0];
  assert.equal(incomplete.algorithm,null);
  assert.deepEqual(incomplete.possibleAlgorithms,['SHA-384']);
  assert.equal(incomplete.possibleAlgorithmsIncomplete,true);
});

test('method argument resolution declines open receivers, dynamic arguments, writes and exceeded budgets', () => {
  for (const source of [
    'export '+parameterized+"new Item().run('sha384');",
    parameterized+"new Item().run(dynamic);",
    parameterized+"new Item().run('sha384');new Item().run(dynamic);",
    parameterized+"new Item().run('sha256');new Item().run('sha384');new Item().run('sha512');",
    parameterized+"new Item().run();",
    parameterized+"new Item().run('sha384',1);",
    parameterized+"new Item().run(...args);",
    parameterized+"new Item(1).run('sha384');",
    parameterized+"const i=new Item();escape(i);i.run('sha384');",
    parameterized+"const i=new Item();const a=i;a.run('sha384');a.run=other;",
    parameterized+"const i=new Item();i.run('sha384');i.run.call(other,'md5');",
    parameterized+"const i=new Item();if(flag)i.run('sha384');",
    parameterized+"new Item()?.run('sha384');",
    parameterized+"new Item().run('sha384');".repeat(33),
    parameterized+"const i=new Item();"+ "i.run('sha384');".repeat(33),
    parameterized+"class Other extends Item{} new Other().run('sha384');",
    parameterized+"Item.prototype.run=other;new Item().run('sha384');",
    multiMethod+"new Item().run(getLabel(),'sha384',0);",
    "class Item {run(a='sha384'){return H(a)}} new Item().run('sha384');",
    "class Item {run(...a){return H(a)}} new Item().run('sha384');",
    "class Item {run(a){a='md5';return H(a)}} new Item().run('sha384');",
    "class Item {run(a){return H(a)} constructor(){escape(this)}} new Item().run('sha384');",
    "class Item {run(a){return H(a)} field='md5'} new Item().run('sha384');",
    "class Base { constructor(){escape(this)} } class Item extends Base {run(a){return H(a)}} new Item().run('sha384');",
    "class Item {run(a){return H(a)} other(){return this}} new Item().run('sha384');",
    parameterized+"eval(code);new Item().run('sha384');"
  ]) {
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,null,source);
    assert.equal(result[0].possibleAlgorithms,undefined,source);
    assert.equal(result[0].valueSources,undefined,source);
  }
  assert.equal(operations(parameterized+"new Item().run('sha384');".repeat(32))[0].algorithm,'SHA-384');
});


test('closed method compositions resolve bounded concatenation and template strings', () => {
  for (const [expression, args, expected] of [
    ["'sha'+a", "'384'", 'SHA-384'],
    ["a+'512'", "'sha'", 'SHA-512'],
    ["a+b", "'sha','256'", 'SHA-256'],
    ["(a+b)+'4'", "'sha','38'", 'SHA-384'],
    ["`sha${a}`", "'512'", 'SHA-512'],
    ["`${a}${b}`", "'md','5'", 'MD5'],
    ["a+a", "'sha'", null]
  ]) {
    const parameters = args.includes(',') ? 'a,b' : 'a';
    const source = 'class Item {run('+parameters+'){return H('+expression+')}} new Item().run('+args+');';
    const result = operations(source);
    assert.equal(result.length, 1, source);
    assert.equal(result[0].algorithm, expected, source);
  }
  const typed = "class Item {run(a:string,b:string){return H(a+b)}} const i=new Item();const alias=i;alias.run('sha','384');";
  assert.equal(analyzeSource('a.ts',prefix+typed).operations[0].algorithm,'SHA-384');
});

test('composed method arguments preserve call-site correlation and provenance', () => {
  const source=prefix+"import { A,B,C,D } from './config.js';"+
    "class Item {run(a,b){return H(a+b)}} const i=new Item();const alias=i;alias.run(A,B);i.run(C,D);";
  const files=new Map([['a.mjs',source],['config.js',"export const A='md';export const B='5';export const C='sha';export const D='384';"]]);
  const result=analyzeSource('a.mjs',source,createSourceResolver(files)).operations;
  assert.equal(result.length,1);
  assert.equal(result[0].algorithm,null);
  assert.deepEqual(result[0].possibleAlgorithms,['MD5','SHA-384']);
  assert.equal(result[0].possibleAlgorithmsIncomplete,false);
  assert.deepEqual(result[0].valueSources,['config.js']);
  assert.deepEqual(migrationWorklist({operations:result}).operations[0].possibleAlgorithms,['MD5','SHA-384']);
  const same=operations("class Item {run(a,b){return H(a+b)}} new Item().run('sha','384');new Item().run('sha3','84');")[0];
  assert.equal(same.algorithm,'SHA-384');
  const incomplete=operations("class Item {run(a,b){return H(a+b)}} new Item().run('sha','384');new Item().run('custom','x');")[0];
  assert.deepEqual(incomplete.possibleAlgorithms,['SHA-384']);
  assert.equal(incomplete.possibleAlgorithmsIncomplete,true);
});

test('method composition declines coercion, unsupported expressions and open references', () => {
  for (const source of [
    "class Item {run(a){return H('sha'+a)}} new Item().run(384);",
    "class Item {run(a){return H('sha'+a)}} new Item().run(dynamic);",
    "class Item {run(a){return H(a+'384')}} new Item().run({toString(){return 'sha'}});",
    "class Item {run(a){return H(a+'384')}} const i=new Item();escape(i);i.run('sha');",
    "class Item {run(a){return H(a+'384')}} new Item().run('sha');new Item().run(dynamic);",
    "class Item {run(a){return H(a+'384')}} Item.prototype.run=other;new Item().run('sha');",
    "class Item {run(a){return H(a.toLowerCase()+'384')}} new Item().run('SHA');",
    "class Item {run(a){return H(a||'sha384')}} new Item().run('sha384');",
    "class Item {run(a){return H(a+'384')}} new Item().run('sha');new Item().run('x');new Item().run('y');",
    "class Item {run(a){return H(a+'384')}} new Item().run('sha');".replace("'sha'","'"+'x'.repeat(126)+"'"),
    "class Item {run(a){return H("+ '('.repeat(9)+"a"+')'.repeat(9)+"+'384')}} new Item().run('sha');",
    "class Item {run(a){return H("+Array.from({length:17},()=> 'a').join('+')+")}} new Item().run('sha');",
    "class Item {run(a){a='md';return H(a+'5')}} new Item().run('sha');",
    "class Item {run(a){return H(a+'384')} field='md5'} new Item().run('sha');",
    "export class Item {run(a){return H(a+'384')}} new Item().run('sha');"
  ]) {
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,null,source);
    assert.equal(result[0].possibleAlgorithms,undefined,source);
    assert.equal(result[0].valueSources,undefined,source);
  }
});


test('closed method forwarding maps parameters and fixed literals through a bounded local chain', () => {
  for (const [body, invoke, expected] of [
    ["run(a){return H(a)} start(a){return this.run(a)}", "new Item().start('sha384');", 'SHA-384'],
    ["run(a,b){return H(a+b)} start(b,a){return this.run(a,b)}", "new Item().start('512','sha');", 'SHA-512'],
    ["run(a,b){return H(a+b)} start(b){return this.run('sha',b)}", "new Item().start('256');", 'SHA-256'],
    ["run(a){return H(a)} start(){return this.run('md5')}", "new Item().start();", 'MD5'],
    ["run(a){return H(a)} next(a){return this.run(a)} start(a){return this.next(a)}", "const i=new Item();const alias=i;alias.start('sha384');", 'SHA-384'],
    ["run(a,b){return H(a+b)} next(x,y){return this.run(y,x)} start(a){return this.next(a,'sha')}", "new Item().start('512');", 'SHA-512'],
    ["run(label,a){return H(a)} start(a,label){return this.run(label,a)}", "new Item().start('sha384',true);", 'SHA-384']
  ]) {
    const source = 'class Item {'+body+'} '+invoke;
    const result = operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,expected,source);
  }
  const typed="class Item {run(a:string){return H(a)} start(a:string){return this.run(a)}} new Item().start('sha384');";
  assert.equal(analyzeSource('a.ts',prefix+typed).operations[0].algorithm,'SHA-384');
  for (const steps of [4,5]) {
    const chain=Array.from({length:steps},(_,i)=>'f'+i+'(a){return this.'+(i?'f'+(i-1):'run')+'(a)}').join(' ');
    const source='class Item {run(a){return H(a)} '+chain+'} new Item().f'+(steps-1)+"('sha384');";
    assert.equal(operations(source)[0].algorithm,steps===4?'SHA-384':null);
  }
});

test('forwarded method arguments retain correlated imported candidates and operation identity', () => {
  const source=prefix+"import { A,B,C,D } from './config.js';"+
    "class Item {run(a,b){return H(a+b)} start(b,a){return this.run(a,b)}} "+
    "const i=new Item();const alias=i;alias.start(B,A);i.start(D,C);";
  const files=new Map([['a.mjs',source],['config.js',"export const A='md';export const B='5';export const C='sha';export const D='384';"]]);
  const result=analyzeSource('a.mjs',source,createSourceResolver(files)).operations;
  assert.equal(result.length,1);
  assert.equal(result[0].algorithm,null);
  assert.deepEqual(result[0].possibleAlgorithms,['MD5','SHA-384']);
  assert.equal(result[0].possibleAlgorithmsIncomplete,false);
  assert.deepEqual(result[0].valueSources,['config.js']);
  assert.deepEqual(migrationWorklist({operations:result}).operations[0].possibleAlgorithms,['MD5','SHA-384']);
});

test('method forwarding declines multiple entry points, open receivers and unsupported transformations', () => {
  for (const [body, invoke] of [
    ["run(a){return H(a)} start(a){return this.run(a)} other(a){return this.run(a)}","new Item().start('sha384');"],
    ["run(a){return H(a)} start(a){return this.run(a)}","new Item().start('sha384');new Item().run('md5');"],
    ["run(a){return H(a)} start(a){return this.run(a)}","const i=new Item();escape(i);i.start('sha384');"],
    ["run(a){return H(a)} start(a){return this.run(a)}","Item.prototype.run=other;new Item().start('sha384');"],
    ["run(a){return H(a)} start(a){return this.run(a)}","new Item().start(dynamic);"],
    ["run(a){return H(a)} start(a){return this.run(a)}","new Item().start('sha384');new Item().start(dynamic);"],
    ["run(a){return H(a)} start(a){return this.run(a+'384')}","new Item().start('sha');"],
    ["run(a){return H(a)} start(a){return this.run(...a)}","new Item().start('sha384');"],
    ["run(a){return H(a)} start(a){return this?.run(a)}","new Item().start('sha384');"],
    ["run(a){return H(a)} start(a){return this.run?.(a)}","new Item().start('sha384');"],
    ["run(a){return H(a)} start(a){return this['run'](a)}","new Item().start('sha384');"],
    ["run(a){return H(a)} start(a){sideEffect();return this.run(a)}","new Item().start('sha384');"],
    ["run(a){return H(a)} start(a,b){return this.run(a)}","new Item().start('sha384','md5');"],
    ["run(a,b){return H(a+b)} start(a,b){return this.run(a,a)}","new Item().start('sha','384');"],
    ["run(a){return H(a)} start(a='sha384'){return this.run(a)}","new Item().start('sha384');"],
    ["run(a){return H(a)} start(a){return this.run(other)}","new Item().start('sha384');"],
    ["run(a){return H(a)} start(a){return this.run(a)} cycle(a){return this.cycle(a)}","new Item().start('sha384');"],
    ["run(a){return H(a)} start(a){return this.run(a)} constructor(){escape(this)}","new Item().start('sha384');"],
    ["run(a){return H(a)} start(a){return this.run(a)}","new Item().start('sha384');".repeat(33)]
  ]) {
    const source='class Item {'+body+'} '+invoke;
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,null,source);
    assert.equal(result[0].possibleAlgorithms,undefined,source);
    assert.equal(result[0].valueSources,undefined,source);
  }
});


const injected = "class Item { #provider; constructor(provider){this.#provider=provider} run(){return H(this.#provider.name())} }\n";
const provider = "class Provider { name(){return 'sha384'} }\n";
const legacyProvider = "class Legacy { name(){return 'md5'} }\n";

test('closed constructor injection resolves fresh local provider instances', () => {
  for (const source of [
    provider+injected+'new Item(new Provider()).run();',
    provider+injected+'const i=new Item(new Provider());const alias=i;alias.run();',
    provider+injected+'new Item(new Provider()).run();new Item(new Provider()).run();',
    provider+"class Item { provider; constructor(p){this.provider=p} run(){return H(this.provider.name())} } new Item(new Provider()).run();",
    "class Provider { label(){return 'service'} name(){return 'sha384'} } "+injected+'new Item(new Provider()).run();'
  ]) {
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,'SHA-384',source);
    assert.equal(result[0].confidence,'static-call',source);
  }
  const typed=provider+"class Item { #provider: {name():string}; constructor(p:{name():string}){this.#provider=p} run(){return H(this.#provider.name())} } new Item(new Provider()).run();";
  assert.equal(analyzeSource('a.ts',prefix+typed).operations[0].algorithm,'SHA-384');
});

test('distinct injected provider classes preserve candidates and migration review', () => {
  const source=provider+legacyProvider+injected+
    'const a=new Item(new Provider());const b=new Item(new Legacy());const alias=b;a.run();alias.run();';
  const result=operations(source);
  assert.equal(result.length,1);
  assert.equal(result[0].algorithm,null);
  assert.deepEqual(result[0].possibleAlgorithms,['MD5','SHA-384']);
  assert.equal(result[0].possibleAlgorithmsIncomplete,false);
  assert.deepEqual(migrationWorklist({operations:result}).operations[0].possibleAlgorithms,['MD5','SHA-384']);
  const incomplete=operations(provider+"class Unknown { name(){return 'custom'} } "+injected+
    'new Item(new Provider()).run();new Item(new Unknown()).run();')[0];
  assert.deepEqual(incomplete.possibleAlgorithms,['SHA-384']);
  assert.equal(incomplete.possibleAlgorithmsIncomplete,true);
});

test('injected provider resolution declines escapes, open classes and side effects', () => {
  const cases=[
    provider+injected+'const p=new Provider();escape(p);new Item(p).run();',
    provider+injected+'new Item(factory()).run();',
    provider+injected+"new Item({name(){return 'sha384'}}).run();",
    provider+injected+'new Item(new Provider(1)).run();',
    provider+injected+'new Item(new Provider()).run();new Provider();',
    provider+injected+'Provider.prototype.name=other;new Item(new Provider()).run();',
    provider+injected+'escape(Provider);new Item(new Provider()).run();',
    'export '+provider+injected+'new Item(new Provider()).run();',
    provider+'export '+injected+'new Item(new Provider()).run();',
    provider+injected+'const i=new Item(new Provider());escape(i);i.run();',
    provider+injected+'const i=new Item(new Provider());i.run=other;i.run();',
    provider+injected+'new Item(new Provider()).run();new Item(dynamic).run();',
    provider+injected+'new Item(new Provider()).run();'.repeat(33),
    provider+injected+'class Child extends Provider{} escape(Child);new Item(new Child()).run();',
    "class Provider { constructor(){escape(this)} name(){return 'sha384'} } "+injected+'new Item(new Provider()).run();',
    "class Provider { name(){return dynamic} } "+injected+'new Item(new Provider()).run();',
    "class Provider { get name(){return ()=> 'sha384'} } "+injected+'new Item(new Provider()).run();',
    "class Provider { name(){return 'sha384'} other(){return this} } "+injected+'new Item(new Provider()).run();',
    provider+"class Item { p; constructor(p){this.p=p;escape(p)} run(){return H(this.p.name())} } new Item(new Provider()).run();",
    provider+"class Item { p; constructor(p){this.p=p} run(){return H(this.p?.name())} } new Item(new Provider()).run();",
    provider+"class Item { p; constructor(p){this.p=p} run(){return H(this.p.name(1))} } new Item(new Provider()).run();",
    provider+"class Item { p; constructor(p){this.p=p} run(){return H(this.p.name())} replace(){this.p=other} } new Item(new Provider()).run();",
    provider+legacyProvider+"class Third {name(){return 'sha512'}} "+injected+
      'new Item(new Provider()).run();new Item(new Legacy()).run();new Item(new Third()).run();'
  ];
  for (const source of cases) {
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,null,source);
    assert.equal(result[0].possibleAlgorithms,undefined,source);
  }
});
