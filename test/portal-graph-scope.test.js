import assert from 'node:assert/strict';
import {test} from 'node:test';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {schemaSummary,vendorManifest} from '../scripts/portal-graph-scope.js';
test('schema records field types without reproducing raw graph contents',()=>{
 const result=schemaSummary('{"type":"module","path":"private/path","id":1}\n{"type":"module","id":"x"}');
 assert.deepEqual(result.module,{count:2,fields:{id:['number','string'],path:['string'],type:['string']}});
 assert.throws(()=>schemaSummary('{"path":"a"}'));
});
test('vendored metadata never guesses a missing version',()=>{
 const root=mkdtempSync(join(tmpdir(),'vendor-evidence-'));
 try{
  mkdirSync(join(root,'react'));
  writeFileSync(join(root,'react','package.json'),'{"name":"react","version":"19.0.0"}');
  assert.equal(vendorManifest(root,'react').version,'19.0.0');
  assert.equal(vendorManifest(root,'unknown').status,'unresolved');
  assert.throws(()=>vendorManifest(root,'..'));
 }finally{rmSync(root,{recursive:true,force:true});}
});
