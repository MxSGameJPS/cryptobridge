import {test} from 'node:test';
import assert from 'node:assert/strict';
import {partitionScopes,validatePartition,compareEvidence} from '../scripts/self-inventory-budget-research.js';
test('research scopes are disjoint and retain all non-infrastructure entries',()=>{
  assert.deepEqual(partitionScopes(['reviews','packages','doc','.git','node_modules']),[
    {name:'non-review',exclude:['reviews']},{name:'review',exclude:['doc','packages']}]);
  assert.throws(()=>partitionScopes(['packages']));
  assert.throws(()=>partitionScopes(['reviews','reviews']));
});
test('partition rejects truncation, unexpected skips and out-of-scope evidence',()=>{
  const report={coverage:{truncated:false},skipped:[],lexicalSkipped:[],semanticSkipped:[],findings:[{file:'reviews/test.js'}],operations:[]};
  assert.doesNotThrow(()=>validatePartition(report,'review'));
  assert.throws(()=>validatePartition(report,'non-review'));
  assert.throws(()=>validatePartition({...report,coverage:{truncated:true}},'review'));
  assert.throws(()=>validatePartition({...report,lexicalSkipped:[{reason:'finding-limit'}]},'review'));
  assert.throws(()=>validatePartition({...report,semanticSkipped:[{reason:'analysis-error'}]},'review'));
});

test('equivalence compares exact records and multiplicities, not only totals',()=>{
  const full={operations:[{file:'a.js',algorithm:'a'}],semanticSkipped:[{file:'b.js',reason:'crypto-binding-escape'}],unsupportedFiles:[],findings:[{file:'a.js',line:1}]};
  const a={operations:[{algorithm:'a',file:'a.js'}],semanticSkipped:[],unsupportedFiles:[],findings:[{line:1,file:'a.js'},{file:'a.js',line:2}]};
  const b={operations:[],semanticSkipped:full.semanticSkipped,unsupportedFiles:[],findings:[]};
  assert.deepEqual(compareEvidence(full,[a,b]),{operationsEqual:true,semanticSkippedEqual:true,unsupportedFilesEqual:true,globalLexicalSubset:true,additionalLexicalOccurrences:1});
  assert.equal(compareEvidence(full,[{...a,operations:[{file:'a.js',algorithm:'b'}]},b]).operationsEqual,false);
  assert.equal(compareEvidence({...full,findings:[...full.findings,...full.findings]},[a,b]).globalLexicalSubset,false);
  assert.equal(compareEvidence(full,[a,{...b,semanticSkipped:[{file:'b.js',reason:'other'}]}]).semanticSkippedEqual,false);
});
