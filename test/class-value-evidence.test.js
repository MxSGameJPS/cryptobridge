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
    own + 'const instance = new Item(); instance.run();',
    own + 'new Item().run(); new Item().run();',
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
