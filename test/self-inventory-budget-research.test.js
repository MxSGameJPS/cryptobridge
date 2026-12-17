import {test} from 'node:test';
import assert from 'node:assert/strict';
import {partitionScopes,validatePartition} from '../scripts/self-inventory-budget-research.js';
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
