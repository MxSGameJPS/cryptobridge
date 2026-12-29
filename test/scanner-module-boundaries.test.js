import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import ts from 'typescript';
import { algorithmEvidence } from '../packages/scanner/algorithm-evidence.js';
import { analyzeSource, createSourceResolver } from '../packages/scanner/semantic.js';

test('semantic classifier retains bounded native and JOSE contexts after extraction', () => {
  const native = method => ({library:'node:crypto',method});
  assert.deepEqual(algorithmEvidence('RSA-MD5', native('createHash')), {algorithm:'MD5'});
  assert.deepEqual(algorithmEvidence('RSA-MD5', native('createCipheriv')), {algorithm:null});
  assert.deepEqual(algorithmEvidence('secp256k1', native('createECDH')), {algorithm:'secp256k1'});
  assert.deepEqual(algorithmEvidence('secp256k1', native('generateKeyPairSync')), {algorithm:null});
  assert.deepEqual(algorithmEvidence('secp256k1', {...native('generateKeyPairSync'),nativeCurve:true}), {algorithm:'secp256k1'});
  assert.deepEqual(algorithmEvidence('RS256',{library:'jose'}),{algorithm:'RSA',parameters:{joseAlgorithm:'RS256'}});
  assert.deepEqual(algorithmEvidence({alternatives:['md5',undefined]},native('createHash')),
    {algorithm:null,possibleAlgorithms:['MD5'],possibleAlgorithmsIncomplete:true});
});

test('semantic entry point and extracted modules retain one-way dependencies', async () => {
  const root = new URL('../packages/scanner/', import.meta.url);
  const modules = ['module-binding.js','algorithm-evidence.js','ast-values.js','literal-attribution.js','source-resolver.js'];
  const extracted = ['binding-flow.js','operation-arguments.js','record-values.js','constant-value.js',
    'key-evidence.js','webcrypto-evidence.js','wrapper-operation.js'];
  const entry = 'semantic.js';
  const split = [...extracted,entry];
  const files = (await readdir(root,{recursive:true})).filter(file=>file.endsWith('.js'))
    .map(file=>file.replaceAll('\\','/'));
  const graph = new Map();
  for (const file of files) {
    const url = new URL(file,root);
    const source = await readFile(url,'utf8');
    if (split.includes(file)) assert.ok(source.split('\n').length < (file === entry ? 250 : 500),file);
    const imports = ts.preProcessFile(source,true,true).importedFiles
      .filter(item=>item.fileName.startsWith('.'))
      .map(item=>new URL(item.fileName,url).href)
      .filter(href=>href.startsWith(root.href))
      .map(href=>href.slice(root.href.length));
    graph.set(file,imports);
    if (file !== 'scan.js') assert.ok(!imports.includes(entry),file);
  }
  for (const file of split) assert.ok(graph.has(file),file);
  for (const file of modules) assert.ok(split.some(name=>graph.get(name).includes(file)),file);
  const allowed = [
    [],['binding-flow.js'],['binding-flow.js','operation-arguments.js'],
    ['binding-flow.js','operation-arguments.js','record-values.js'],['binding-flow.js'],
    ['binding-flow.js','record-values.js','key-evidence.js'],extracted.slice(0,6),extracted
  ];
  for (const [index,file] of split.entries()) {
    for (const dependency of graph.get(file).filter(name=>split.includes(name))) {
      assert.ok(allowed[index].includes(dependency),file+' -> '+dependency);
    }
  }
  const visiting = new Set();
  const visited = new Set();
  const visit = file => {
    assert.ok(!visiting.has(file),'Circular scanner import: '+file);
    if (visited.has(file)) return;
    visiting.add(file);
    for (const dependency of graph.get(file) ?? []) visit(dependency);
    visiting.delete(file);
    visited.add(file);
  };
  for (const file of split) visit(file);
  const source = "import * as c from 'node:crypto';\nc.createHash('md5');\nc.createECDH('secp256k1');";
  const direct = analyzeSource('input.mjs',source);
  const resolved = analyzeSource('input.mjs',source,createSourceResolver(new Map([['input.mjs',source]])));
  assert.deepEqual(direct,resolved);
  assert.deepEqual(direct.operations.map(item=>item.algorithm),['MD5','secp256k1']);
  assert.equal(direct.operations[0].algorithmColumn,15);
});


test('extracted source resolver preserves unique targets, reference caching and expiration', () => {
  let expired = false;
  const sources = new Map([
    ['consumer.ts', "import { digest } from './value.js';"],
    ['value.ts', "export const digest = 'sha256';"],
    ['broken.js', 'const = ;']
  ]);
  const lookup = createSourceResolver(sources, () => expired);
  assert.equal(lookup.typescriptTarget('consumer.ts','value.js'),'value.ts');
  assert.equal(lookup.typescriptTarget('consumer.js','value.js'),'value.js');
  assert.equal(lookup.exported('value.ts','digest').literal,'sha256');
  assert.equal(lookup.exported('value.ts','digest').literal,'sha256');
  assert.equal(lookup.statistics().literalHits,1);
  assert.equal(lookup('broken.js'),null);
  assert.equal(lookup('broken.js'),null);
  assert.equal(lookup.statistics().contextHits,1);
  expired = true;
  assert.equal(lookup('value.ts'),undefined);
  assert.equal(lookup.exported('value.ts','digest'),undefined);
});
