import assert from 'node:assert/strict';
import {test} from 'node:test';
import {summarizeGraph} from '../scripts/portal-module-graph.js';
test('graph summaries preserve uncertain vendor and unknown package versions',()=>{
  const rows=[{type:'module',path:'[project]/node_modules/next/dist/compiled/react/index.js'},{type:'module',path:'[project]/node_modules/react/index.js'},{type:'edge',path:'[project]/node_modules/unknown/index.js'}];
  const result=summarizeGraph(rows.map(JSON.stringify).join('\n'),[{name:'next',version:'16.5.1'},{name:'react',version:'19.3.1'}]);
  assert.deepEqual(result.installedReferences,[{name:'next',version:'16.5.1'},{name:'react',version:'19.3.1'}]);
  assert.deepEqual(result.vendoredNamesVersionUnresolved,['react']);
  assert.deepEqual(result.unresolvedReferences,['unknown']);
  assert.equal(result.lines,3);
  assert.throws(()=>summarizeGraph('{"type":"module"}',[]));
  assert.throws(()=>summarizeGraph('invalid',[]));
});
