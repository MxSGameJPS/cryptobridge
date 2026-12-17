import {test} from 'node:test';
import assert from 'node:assert/strict';
import {vendorPath,observedFiles,aliasReactRequires} from '../scripts/verify-portal-vendor-sources.js';
test('strictly recognizes only observed vendored JavaScript paths',()=>{
 const prefix='[project]/node_modules/next/dist/compiled/';
 assert.deepEqual(vendorPath(prefix+'react/cjs/react.production.js'),{name:'react',path:'cjs/react.production.js'});
 assert.deepEqual(vendorPath(prefix+'react/cjs/react.production.js [app-client] (ecmascript)'),{name:'react',path:'cjs/react.production.js'});
 assert.equal(vendorPath(prefix+'react/../other.js'),null);
 assert.equal(vendorPath(prefix+'react-experimental/cjs/react.production.js'),null);
 assert.equal(vendorPath(prefix+'process/browser.js?other'),null);
});
test('only positive-sized public graph records enter vendor evidence',()=>{
 const filename='[client-fs]/_next/static/chunks/a.js',path='src/.vercel/output/static/_next/static/chunks/a.js';
 const source_path='[project]/node_modules/next/dist/compiled/react/cjs/react.production.js';
 const rows=[{type:'part',filename,source_path,size:1},{type:'part',filename:'server/a.js',source_path,size:2},{type:'part',filename,source_path,size:0}];
 const result=observedFiles(rows.map(JSON.stringify).join('\n'),[{path}]);
 assert.deepEqual(result,{files:[{name:'react',path:'cjs/react.production.js',outputs:[path]}],unresolved:[]});
 assert.equal(aliasReactRequires("require('react')"),'require("next/dist/compiled/react")');
});
