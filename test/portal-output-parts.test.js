import {test} from 'node:test';
import assert from 'node:assert/strict';
import {publicPath,correlate} from '../scripts/portal-output-parts.js';
const path='src/.vercel/output/static/_next/static/chunks/a.js';
test('public paths match only recognized complete output paths',()=>{
 assert.equal(publicPath('static/chunks/a.js'),path);
 assert.equal(publicPath('/_next/static/chunks/a.js'),path);
 assert.equal(publicPath('[client-fs]/_next/static/chunks/a.js'),path);
 assert.equal(publicPath('[server-fs]/_next/static/chunks/a.js'),null);
 assert.equal(publicPath('[client-fs]/_next/static/chunks/../a.js'),null);
 assert.equal(publicPath('[client-fs]/_next/static/chunks/a.js?x'),null);
 assert.equal(publicPath('server/chunks/a.js'),null);
 assert.equal(publicPath('a.js'),null);
 assert.equal(publicPath('static/chunks/../a.js'),null);
});
test('parts preserve unknown vendor versions, and exclude server and zero-byte parts',()=>{
 const rows=[
 {type:'output',filename:'static/chunks/a.js',coverage:'partial'},
 {type:'part',filename:'static/chunks/a.js',source_path:'[project]/node_modules/next/dist/compiled/react/index.js',size:12},
 {type:'part',filename:'static/chunks/a.js',source_path:'[project]/node_modules/react/index.js',size:0},
 {type:'part',filename:'server/chunks/a.js',source_path:'[project]/node_modules/react/index.js',size:20}];
 const r=correlate(rows.map(JSON.stringify).join('\n'),[{path,outcome:'uid-matched',sha256:'a',bytes:10}],[{name:'next',version:'16.5.1'},{name:'react',version:'19.3.1'}],[]);
 assert.equal(r.matchedOutputs,1);assert.equal(r.withNonzeroParts,1);
 assert.deepEqual(r.outputs[0].parts,[{kind:'vendored',name:'react',version:null,parent:'next',parentVersion:'16.5.1',records:1}]);
 assert.deepEqual(r.coverageLabels,['partial']);
});

test('unmatched static graph paths are recorded without guessing a correspondence',()=>{
  const data=[{type:'output',filename:'[output]/static/chunks/other.js',coverage:'exact'},{type:'output',filename:'/private/static/chunks/other.js',coverage:'exact'}];
  const r=correlate(data.map(JSON.stringify).join('\n'),[{path,outcome:'uid-matched',sha256:'a',bytes:10}],[],[]);
  assert.equal(r.matchedOutputs,0);
  assert.deepEqual(r.unmappedStaticPaths,['[output]/static/chunks/other.js']);
});
