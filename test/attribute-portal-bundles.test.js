import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {sourcePaths,matchingPublicAsset,attributeSource} from '../scripts/attribute-portal-bundles.js';
test('only exact bytes or trailing source map reference can match',()=>{
  const bytes=Buffer.from('const x=1;\n');
  const records=[{path:'a.js',sha256:createHash('sha256').update(bytes).digest('hex'),bytes:bytes.length}];
  assert.equal(matchingPublicAsset(bytes,records).mode,'exact');
  assert.equal(matchingPublicAsset(Buffer.from('const x=1;\n//# sourceMappingURL=a.js.map\n'),records).mode,'source-map-comment-only');
  assert.equal(matchingPublicAsset(Buffer.from('const x=2;\n//# sourceMappingURL=a.js.map\n'),records).mode,'unmatched');
});
test('indexed maps and nested npm paths retain uncertainty for vendored code',()=>{
  assert.deepEqual(sourcePaths({version:3,sections:[{map:{version:3,sources:['a.js']}}]}),['a.js']);
  assert.throws(()=>sourcePaths({version:3,sections:[{url:'external.map'}]}));
  const installed=[{name:'next',version:'16.5.1'},{name:'react',version:'19.3.1'}];
  assert.equal(attributeSource('turbopack:///node_modules/react/index.js',installed).kind,'installed-package');
  assert.equal(attributeSource('turbopack:///node_modules/next/dist/compiled/react/index.js',installed).kind,'vendored-version-unresolved');
  assert.equal(attributeSource('turbopack:///node_modules/unknown/index.js',installed).kind,'unresolved');
});
