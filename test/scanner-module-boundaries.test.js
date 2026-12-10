import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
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
  const modules = ['module-binding.js','algorithm-evidence.js','ast-values.js','literal-attribution.js'];
  const main = await readFile(new URL('semantic.js',root),'utf8');
  assert.ok(main.split('\n').length < 1900);
  for (const file of modules) {
    const source = await readFile(new URL(file,root),'utf8');
    assert.ok(main.includes("'./"+file+"'"));
    assert.doesNotMatch(source,/from\s+['"]\.\/semantic\.js['"]/);
  }
  const source = "import * as c from 'node:crypto';\nc.createHash('md5');\nc.createECDH('secp256k1');";
  const direct = analyzeSource('input.mjs',source);
  const resolved = analyzeSource('input.mjs',source,createSourceResolver(new Map([['input.mjs',source]])));
  assert.deepEqual(direct,resolved);
  assert.deepEqual(direct.operations.map(item=>item.algorithm),['MD5','secp256k1']);
  assert.equal(direct.operations[0].algorithmColumn,15);
});
