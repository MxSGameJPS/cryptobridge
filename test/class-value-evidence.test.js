import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyzeSource } from '../packages/scanner/semantic.js';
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
    own + 'const instance = new Item(); const alias = instance; alias.run();',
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
