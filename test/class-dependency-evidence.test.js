import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource, createSourceResolver } from '../packages/scanner/semantic.js';
import { migrationWorklist } from '../packages/migration/evidence.js';

const prefix = "import {createHash as H} from 'node:crypto';\n";
const consumer = "class Item { #provider; constructor(p){this.#provider=p} run(){return H(this.#provider.name())} }\n";
const configured = "class Provider { #algorithm; constructor(a){this.#algorithm=a} name(){return this.#algorithm} }\n";
const multi = "class Provider { #algorithm; label; constructor(label,a){this.#algorithm=a;this.label=label} name(){return this.#algorithm} }\n";
const operations = source => analyzeSource('a.mjs', prefix + source).operations;

test('configured injected providers resolve constructor parameters by field identity', () => {
  for (const [source, expected] of [
    [configured+consumer+"new Item(new Provider('sha384')).run();",'SHA-384'],
    [configured+consumer+"const i=new Item(new Provider('sha512'));const a=i;a.run();",'SHA-512'],
    [configured+consumer+"new Item(new Provider('sha384')).run();new Item(new Provider('sha384')).run();",'SHA-384'],
    ["const ALG='sha256';const ALIAS=ALG;"+configured+consumer+"new Item(new Provider(ALIAS)).run();",'SHA-256'],
    [multi+consumer+"new Item(new Provider('label','md5')).run();",'MD5'],
    [multi+consumer+"new Item(new Provider(true,'sha512')).run();",'SHA-512'],
    ["class Provider { algorithm; constructor(a){this.algorithm=a} name(){return this.algorithm} } "+consumer+"new Item(new Provider('sha384')).run();",'SHA-384']
  ]) {
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,expected,source);
    assert.equal(result[0].confidence,'static-call',source);
  }
  const typed="class Provider { #algorithm:string; constructor(a:string){this.#algorithm=a} name(){return this.#algorithm} } "+
    consumer+"new Item(new Provider('sha384')).run();";
  assert.equal(analyzeSource('a.ts',prefix+typed).operations[0].algorithm,'SHA-384');
  for(const count of [8,9]){
    const names=Array.from({length:count},(_,i)=>'p'+i);
    const declaration='class Provider {'+names.map(n=>'#'+n+';').join('')+
      'constructor('+names.join(',')+'){'+names.map(n=>'this.#'+n+'='+n+';').join('')+
      '} name(){return this.#p0}}';
    const source=declaration+consumer+'new Item(new Provider('+names.map((_,i)=>i?'0':"'sha384'").join(',')+')).run();';
    assert.equal(operations(source)[0].algorithm,count===8?'SHA-384':null);
  }
});

test('configured providers retain distinct candidates and imported source attribution', () => {
  const source=prefix+"import { A,B } from './config.js';"+configured+consumer+
    "const i=new Item(new Provider(A));const j=new Item(new Provider(B));const alias=j;i.run();alias.run();";
  const files=new Map([['a.mjs',source],['config.js',"export const A='md5';export const B='sha384';"]]);
  const result=analyzeSource('a.mjs',source,createSourceResolver(files)).operations;
  assert.equal(result.length,1);
  assert.equal(result[0].algorithm,null);
  assert.deepEqual(result[0].possibleAlgorithms,['MD5','SHA-384']);
  assert.equal(result[0].possibleAlgorithmsIncomplete,false);
  assert.deepEqual(result[0].valueSources,['config.js']);
  assert.deepEqual(migrationWorklist({operations:result}).operations[0].possibleAlgorithms,['MD5','SHA-384']);
  const mixed=operations(configured+"class Legacy {name(){return 'md5'}} "+consumer+
    "new Item(new Provider('sha384')).run();new Item(new Legacy()).run();")[0];
  assert.deepEqual(mixed.possibleAlgorithms,['MD5','SHA-384']);
  const incomplete=operations(configured+consumer+
    "new Item(new Provider('sha384')).run();new Item(new Provider('custom')).run();")[0];
  assert.deepEqual(incomplete.possibleAlgorithms,['SHA-384']);
  assert.equal(incomplete.possibleAlgorithmsIncomplete,true);
});

test('configured provider inference declines dynamic values, field mutations and escaped classes', () => {
  for(const source of [
    configured+consumer+"new Item(new Provider(dynamic)).run();",
    configured+consumer+"new Item(new Provider()).run();",
    configured+consumer+"new Item(new Provider('sha384',1)).run();",
    configured+consumer+"new Item(new Provider(...args)).run();",
    configured+consumer+"new Item(new Provider(384)).run();",
    configured+consumer+"new Item(new Provider('sha384')).run();new Item(new Provider(dynamic)).run();",
    configured+consumer+"new Item(new Provider('sha384')).run();new Provider('md5');",
    configured+consumer+"Provider.prototype.name=other;new Item(new Provider('sha384')).run();",
    configured+consumer+"const p=new Provider('sha384');escape(p);new Item(p).run();",
    configured+consumer+"new Item(new Provider('sha256')).run();new Item(new Provider('sha384')).run();new Item(new Provider('sha512')).run();",
    'export '+configured+consumer+"new Item(new Provider('sha384')).run();",
    multi+consumer+"new Item(new Provider(dynamic,'sha384')).run();",
    "class Provider { #algorithm; constructor(a){this.#algorithm=a;escape(this)} name(){return this.#algorithm} } "+consumer+"new Item(new Provider('sha384')).run();",
    "class Provider { #algorithm; constructor(a){this.#algorithm=a} name(){return this.#algorithm} change(){this.#algorithm='md5'} } "+consumer+"new Item(new Provider('sha384')).run();",
    "class Provider { algorithm='md5'; constructor(a){this.algorithm=a} name(){return this.algorithm} } "+consumer+"new Item(new Provider('sha384')).run();",
    "class Provider { #algorithm; constructor(a='md5'){this.#algorithm=a} name(){return this.#algorithm} } "+consumer+"new Item(new Provider('sha384')).run();",
    "class Provider { #algorithm; constructor(a){this.#algorithm=a} get name(){return this.#algorithm} } "+consumer+"new Item(new Provider('sha384')).run();",
    configured+consumer+"class Child extends Provider {constructor(a){super(a);escape(this)}} new Item(new Child('sha384')).run();",
    configured+consumer+"eval(code);new Item(new Provider('sha384')).run();",
    configured+consumer+"new Item(new Provider('"+'x'.repeat(129)+"')).run();"
  ]){
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,null,source);
    assert.equal(result[0].possibleAlgorithms,undefined,source);
    assert.equal(result[0].valueSources,undefined,source);
  }
  const source=prefix+"import { ALG } from './config.js';"+configured+consumer+
    "new Item(new Provider(ALG)).run();new Item(new Provider(dynamic)).run();";
  const files=new Map([['a.mjs',source],['config.js',"export const ALG='sha384';"]]);
  const result=analyzeSource('a.mjs',source,createSourceResolver(files)).operations[0];
  assert.equal(result.algorithm,null);
  assert.equal(result.valueSources,undefined);
});


const literalProvider = "class Provider {name(){return 'sha384'}}\n";

test('closed shared providers resolve ordered const bindings and aliases', () => {
  for (const source of [
    literalProvider+consumer+'const p=new Provider();new Item(p).run();',
    configured+consumer+"const p=new Provider('sha384');new Item(p).run();",
    configured+consumer+"const p=new Provider('sha384');const a=p;const b=a;new Item(b).run();",
    configured+consumer+"const p=new Provider('sha384');new Item(p).run();new Item(p).run();",
    configured+consumer+"const p=new Provider('sha384');const a=p;const b=p;new Item(a).run();new Item(b).run();",
    configured+consumer+"const p=new Provider('sha384');const a=p;const i=new Item(a);const alias=i;alias.run();new Item(p).run();",
    configured+consumer+"const p=new Provider('sha384');new Item(p).run();new Item(new Provider('sha384')).run();",
    multi+consumer+"const p=new Provider(true,'sha384');const a=p;new Item(a).run();"
  ]) {
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,'SHA-384',source);
    assert.equal(result[0].confidence,'static-call',source);
  }
  for(const depth of [8,9]){
    const aliases=Array.from({length:depth},(_,i)=>'const a'+i+'='+(i?'a'+(i-1):'p')+';').join('');
    const source=configured+consumer+"const p=new Provider('sha384');"+aliases+'new Item(a'+(depth-1)+').run();';
    assert.equal(operations(source)[0].algorithm,depth===8?'SHA-384':null);
  }
  for(const count of [32,33]){
    const aliases=Array.from({length:count},(_,i)=>'const a'+i+'=p;new Item(a'+i+').run();').join('');
    assert.equal(operations(configured+consumer+"const p=new Provider('sha384');"+aliases)[0].algorithm,count===32?'SHA-384':null);
  }
  const branches=Array.from({length:17},(_,i)=>'const a'+i+'=p;const b'+i+'=a'+i+';new Item(b'+i+').run();').join('');
  assert.equal(operations(configured+consumer+"const p=new Provider('sha384');"+branches)[0].algorithm,null);
});

test('shared provider values retain imported sources without duplicating operations', () => {
  const source=prefix+"import { A,B } from './config.js';"+configured+consumer+
    "const p=new Provider(A);const q=new Provider(B);const a=p;const b=q;new Item(a).run();new Item(p).run();new Item(b).run();";
  const files=new Map([['a.mjs',source],['config.js',"export const A='md5';export const B='sha384';"]]);
  const result=analyzeSource('a.mjs',source,createSourceResolver(files)).operations;
  assert.equal(result.length,1);
  assert.equal(result[0].algorithm,null);
  assert.deepEqual(result[0].possibleAlgorithms,['MD5','SHA-384']);
  assert.equal(result[0].possibleAlgorithmsIncomplete,false);
  assert.deepEqual(result[0].valueSources,['config.js']);
  assert.deepEqual(migrationWorklist({operations:result}).operations[0].possibleAlgorithms,['MD5','SHA-384']);
  files.set('a.mjs',source+'escape(b);');
  const unresolved=analyzeSource('a.mjs',files.get('a.mjs'),createSourceResolver(files)).operations[0];
  assert.equal(unresolved.algorithm,null);
  assert.equal(unresolved.possibleAlgorithms,undefined);
  assert.equal(unresolved.valueSources,undefined);
});

test('shared provider inference declines any unverified use of a binding or alias', () => {
  const initial="const p=new Provider('sha384');";
  for(const suffix of [
    'new Item(p).run();escape(p);',
    'new Item(p).run();p.name=other;',
    'new Item(p).run();Object.setPrototypeOf(p,other);',
    'const a=p;new Item(a).run();escape(a);',
    'const a=p;new Item(a).run();const unused=a;',
    'const a=p;new Item(a).run();a=other;',
    'let a=p;new Item(a).run();',
    'var a=p;new Item(a).run();',
    'export const a=p;new Item(a).run();',
    'new Item(p).run();export {p};',
    'const a=p;new Item(a).run();export {a};',
    'const a=p;new Item(a).run();const obj={p};',
    'const a=p;new Item(a).run();const arr=[a];',
    'const a=p;new Item(a).run();p.name();',
    'const a=p;new Item(a).run();new Other(p);',
    'const a=p;new Item(a).run();eval(code);',
    'const a=p,b=a;new Item(b).run();',
    'const a=p||other;new Item(a).run();',
    'const a=p;function f(){new Item(a).run()}f();',
    'const a=p;new Item(a).run();new Item(dynamic).run();',
    'const a=p;new Item(a).run();new Provider("md5");'
  ]){
    const result=operations(configured+consumer+initial+suffix);
    assert.equal(result.length,1,suffix);
    assert.equal(result[0].algorithm,null,suffix);
    assert.equal(result[0].possibleAlgorithms,undefined,suffix);
    assert.equal(result[0].valueSources,undefined,suffix);
  }
  for(const source of [
    "let p=new Provider('sha384');new Item(p).run();",
    "export const p=new Provider('sha384');new Item(p).run();",
    "const a=p;const p=new Provider('sha384');new Item(a).run();",
    "new Item(p).run();const p=new Provider('sha384');"
  ]){
    assert.equal(operations(configured+consumer+source)[0].algorithm,null,source);
  }
});


test('closed provider hierarchies resolve inherited and overridden literal methods', () => {
  for (const [source, expected] of [
    [literalProvider+"class Child extends Provider{} "+consumer+'new Item(new Child()).run();','SHA-384'],
    [literalProvider+"class Child extends Provider{name(){return 'sha512'}} "+consumer+'new Item(new Child()).run();','SHA-512'],
    [literalProvider+"class Middle extends Provider{name(){return 'sha512'}} class Child extends Middle{} "+consumer+'new Item(new Child()).run();','SHA-512'],
    ["class Base{} class Provider extends Base{name(){return 'sha384'}} "+consumer+'new Item(new Provider()).run();','SHA-384'],
    [literalProvider+"class Child extends Provider{} "+consumer+'const p=new Child();const a=p;new Item(p).run();new Item(a).run();','SHA-384'],
    [literalProvider+"class A extends Provider{} class B extends Provider{} "+consumer+'new Item(new A()).run();new Item(new B()).run();new Item(new Provider()).run();','SHA-384']
  ]) {
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,expected,source);
    assert.equal(result[0].confidence,'static-call',source);
  }
  for(const depth of [4,5]){
    const chain=Array.from({length:depth},(_,i)=>'class C'+i+' extends '+(i?'C'+(i-1):'Provider')+'{} ').join('');
    const source=literalProvider+chain+consumer+'new Item(new C'+(depth-1)+'()).run();';
    assert.equal(operations(source)[0].algorithm,depth===4?'SHA-384':null);
  }
});

test('polymorphic provider branches retain actual candidates without counting overridden base values', () => {
  const hierarchy="class Base{name(){return 'sha256'}} class Modern extends Base{name(){return 'sha384'}} "+
    "class Legacy extends Base{name(){return 'md5'}} ";
  const source=hierarchy+consumer+'const a=new Modern();const b=new Legacy();new Item(a).run();new Item(b).run();';
  const result=operations(source);
  assert.equal(result.length,1);
  assert.equal(result[0].algorithm,null);
  assert.deepEqual(result[0].possibleAlgorithms,['MD5','SHA-384']);
  assert.equal(result[0].possibleAlgorithmsIncomplete,false);
  assert.deepEqual(migrationWorklist({operations:result}).operations[0].possibleAlgorithms,['MD5','SHA-384']);
  const mixed=operations(hierarchy+consumer+'new Item(new Modern()).run();new Item(new Legacy()).run();new Item(new Base()).run();')[0];
  assert.equal(mixed.algorithm,null);
  assert.equal(mixed.possibleAlgorithms,undefined);
  const imported=prefix+"import { ALG } from './config.js';"+configured+
    "class Base{name(){return 'sha256'}} class Legacy extends Base{name(){return 'md5'}} "+consumer+
    "new Item(new Provider(ALG)).run();new Item(new Legacy()).run();";
  const files=new Map([['a.mjs',imported],['config.js',"export const ALG='sha384';"]]);
  const operation=analyzeSource('a.mjs',imported,createSourceResolver(files)).operations[0];
  assert.deepEqual(operation.possibleAlgorithms,['MD5','SHA-384']);
  assert.deepEqual(operation.valueSources,['config.js']);
});

test('provider hierarchy inference declines open branches, dynamic overrides and constructor effects', () => {
  const child="class Child extends Provider{} ";
  const invoke='new Item(new Child()).run();';
  for(const source of [
    'export '+literalProvider+child+consumer+invoke,
    literalProvider+'export '+child+consumer+invoke,
    literalProvider+child+consumer+invoke+'escape(Provider);',
    literalProvider+child+consumer+invoke+'escape(Child);',
    literalProvider+child+consumer+invoke+'new Provider();',
    literalProvider+child+consumer+invoke+'class Other extends Provider{}',
    literalProvider+child+consumer+invoke+'class Other extends Child{}',
    literalProvider+child+consumer+invoke+'Provider.prototype.name=other;',
    literalProvider+child+consumer+invoke+'Child.prototype.name=other;',
    literalProvider+child+consumer+invoke+'const alias=Child;',
    literalProvider+"class Child extends Provider{name(){return dynamic}} "+consumer+invoke,
    literalProvider+"class Child extends Provider{name(){return super.name()}} "+consumer+invoke,
    literalProvider+"class Child extends Provider{get name(){return ()=> 'md5'}} "+consumer+invoke,
    literalProvider+"class Child extends Provider{name='md5'} "+consumer+invoke,
    literalProvider+"class Child extends Provider{constructor(){super();escape(this)}} "+consumer+invoke,
    "class Provider{constructor(){escape(this)} name(){return 'sha384'}} "+child+consumer+invoke,
    "class Provider{name(){return dynamic}} class Child extends Provider{name(){return 'sha384'}} "+consumer+invoke,
    "class Child extends factory(){name(){return 'sha384'}} "+consumer+invoke,
    "class Provider{static name(){return 'sha384'}} "+child+consumer+invoke,
    literalProvider+child+consumer+'new Item(new Child(1)).run();',
    literalProvider+child+consumer+'const p=new Child();escape(p);new Item(p).run();',
    literalProvider+child+consumer+'eval(code);'+invoke
  ]){
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,null,source);
    assert.equal(result[0].possibleAlgorithms,undefined,source);
    assert.equal(result[0].valueSources,undefined,source);
  }
  for(const count of [32,33]){
    const branches=Array.from({length:count},(_,i)=>'class C'+i+' extends Provider{} ').join('');
    const invocations=Array.from({length:count},(_,i)=>'new Item(new C'+i+'()).run();').join('');
    assert.equal(operations(literalProvider+branches+consumer+invocations)[0].algorithm,count===32?'SHA-384':null);
  }
  const wide=Array.from({length:13},(_,i)=>Array.from({length:5},(_,j)=>
    'class C'+i+'_'+j+(j?' extends C'+i+'_'+(j-1):'')+' {name(){return "sha384"}} ').join('')).join('');
  const calls=Array.from({length:13},(_,i)=>'new Item(new C'+i+'_4()).run();').join('');
  assert.equal(operations(wide+consumer+calls)[0].algorithm,null);
});


test('configured provider hierarchies resolve implicit and explicit constructor forwarding', () => {
  for(const [source, expected] of [
    [configured+"class Child extends Provider{} "+consumer+"new Item(new Child('sha384')).run();",'SHA-384'],
    [configured+"class Child extends Provider{constructor(a){super(a)}} "+consumer+"new Item(new Child('sha512')).run();",'SHA-512'],
    [configured+"class Middle extends Provider{constructor(a){super(a)}} class Child extends Middle{} "+consumer+"const p=new Child('md5');const a=p;new Item(a).run();new Item(p).run();",'MD5'],
    [multi+"class Child extends Provider{constructor(a,label){super(label,a)}} "+consumer+"new Item(new Child('sha256',true)).run();",'SHA-256'],
    ["class Provider{algorithm;constructor(a){this.algorithm=a}} class Child extends Provider{name(){return this.algorithm}} "+consumer+"new Item(new Child('sha384')).run();",'SHA-384'],
    [configured+"class A extends Provider{} class B extends Provider{} "+consumer+"new Item(new A('sha384')).run();new Item(new B('sha384')).run();new Item(new Provider('sha384')).run();",'SHA-384']
  ]){
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,expected,source);
    assert.equal(result[0].confidence,'static-call',source);
  }
  for(const depth of [4,5]){
    const chain=Array.from({length:depth},(_,i)=>'class C'+i+' extends '+(i?'C'+(i-1):'Provider')+'{} ').join('');
    const source=configured+chain+consumer+"new Item(new C"+(depth-1)+"('sha384')).run();";
    assert.equal(operations(source)[0].algorithm,depth===4?'SHA-384':null);
  }
});

test('configured provider branches preserve imported candidates and ordered constructor arguments', () => {
  const hierarchy=multi+"class Modern extends Provider{constructor(a,label){super(label,a)}} class Legacy extends Provider{} ";
  const source=prefix+"import { A,B } from './config.js';"+hierarchy+consumer+
    "const p=new Modern(A,true);const q=new Legacy('legacy',B);const alias=p;new Item(alias).run();new Item(q).run();";
  const files=new Map([['a.mjs',source],['config.js',"export const A='sha384';export const B='md5';"]]);
  const result=analyzeSource('a.mjs',source,createSourceResolver(files)).operations;
  assert.equal(result.length,1);
  assert.equal(result[0].algorithm,null);
  assert.deepEqual(result[0].possibleAlgorithms,['MD5','SHA-384']);
  assert.equal(result[0].possibleAlgorithmsIncomplete,false);
  assert.deepEqual(result[0].valueSources,['config.js']);
  assert.deepEqual(migrationWorklist({operations:result}).operations[0].possibleAlgorithms,['MD5','SHA-384']);
  files.set('a.mjs',source+'escape(Provider);');
  const unresolved=analyzeSource('a.mjs',files.get('a.mjs'),createSourceResolver(files)).operations[0];
  assert.equal(unresolved.algorithm,null);
  assert.equal(unresolved.possibleAlgorithms,undefined);
  assert.equal(unresolved.valueSources,undefined);
});

test('configured provider inheritance rejects unsupported constructors, shadowing and open references', () => {
  const child="class Child extends Provider{} ";
  const invoke="new Item(new Child('sha384')).run();";
  for(const source of [
    'export '+configured+child+consumer+invoke,
    configured+'export '+child+consumer+invoke,
    configured+child+consumer+invoke+'escape(Provider);',
    configured+child+consumer+invoke+'class Other extends Provider{}',
    configured+child+consumer+invoke+'Provider.prototype.name=other;',
    configured+child+consumer+invoke+"new Provider('md5');",
    configured+child+consumer+"new Item(new Child()).run();",
    configured+child+consumer+"new Item(new Child(dynamic)).run();",
    configured+child+consumer+"new Item(new Child('sha384',1)).run();",
    configured+"class Child extends Provider{constructor(a){super(a);escape(this)}} "+consumer+invoke,
    configured+"class Child extends Provider{constructor(a){super('md5')}} "+consumer+invoke,
    configured+"class Child extends Provider{constructor(a){super(...a)}} "+consumer+invoke,
    configured+"class Child extends Provider{constructor(a='md5'){super(a)}} "+consumer+invoke,
    configured+"class Child extends Provider{constructor(a,b){super(a)}} "+consumer+invoke,
    configured+"class Child extends Provider{name(){return 'md5'}} "+consumer+invoke,
    configured+"class Child extends Provider{#algorithm;name2(){return 'md5'}} "+consumer+invoke,
    configured+"class Child extends Provider{get label(){return 'md5'}} "+consumer+invoke,
    "class Provider{#algorithm;constructor(a){this.#algorithm=a}} class Child extends Provider{name(){return this.#algorithm}} "+consumer+invoke,
    "class Provider{algorithm;constructor(a){this.algorithm=a}} class Child extends Provider{algorithm='md5';name(){return this.algorithm}} "+consumer+invoke,
    configured+child+consumer+"const p=new Child('sha384');escape(p);new Item(p).run();",
    configured+child+consumer+'eval(code);'+invoke
  ]){
    const result=operations(source);
    assert.equal(result.length,1,source);
    assert.equal(result[0].algorithm,null,source);
    assert.equal(result[0].possibleAlgorithms,undefined,source);
    assert.equal(result[0].valueSources,undefined,source);
  }
});
