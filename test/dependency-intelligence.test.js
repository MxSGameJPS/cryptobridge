import {test} from 'node:test';
import assert from 'node:assert/strict';
import {npmEntries,pythonEntries,queries,evaluateBatch} from '../scripts/check-dependency-intelligence.js';
const fixture={lockfileVersion:3,packages:{'':{},'node_modules/example':{version:'1.2.3',resolved:'https://registry.npmjs.org/example/-/example-1.2.3.tgz',integrity:'sha512-'+Buffer.alloc(64).toString('base64'),license:'MIT'}}};
test('exact npm identities and license review',()=>{
  const values=npmEntries(fixture,'fixture');assert.equal(values[0].package.name,'example');assert.equal(values[0].licenseReview,false);
  assert.equal(queries([...values,...values]).length,1);
  const altered=structuredClone(fixture);altered.packages['node_modules/example'].resolved='https://registry.npmjs.org/other/-/other-1.2.3.tgz';assert.throws(()=>npmEntries(altered,'fixture'));
  delete fixture.packages['node_modules/example'].license;assert.equal(npmEntries(fixture,'fixture')[0].licenseReview,true);
});
test('pinned Python requirements reject unpinned or unhashed inputs',()=>{
  const value='fixture==1.2.3 \\\n --hash=sha256:'+'a'.repeat(64)+'\n';
  assert.equal(pythonEntries(value)[0].package.ecosystem,'PyPI');
  assert.throws(()=>pythonEntries('fixture>=1'));
  assert.throws(()=>pythonEntries('fixture==1.2.3'));
});
test('OSV blocks both malware and vulnerability records and rejects incomplete data',()=>{
  const batch=[{package:{ecosystem:'npm',name:'example'},version:'1.2.3'}];
  assert.deepEqual(evaluateBatch(batch,{results:[{}]}),[]);
  assert.deepEqual(evaluateBatch(batch,{results:[{vulns:[{id:'MAL-fixture'},{id:'GHSA-fixture'}]}]}).map(x=>x.kind),['malicious-package','known-advisory']);
  for(const response of [{},{results:[]},{results:[null]},{results:[{next_page_token:'later'}]},{results:[{vulns:[{}]}]}])assert.throws(()=>evaluateBatch(batch,response));
});
