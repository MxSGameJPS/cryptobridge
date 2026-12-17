import {test} from 'node:test';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import {lockfiles} from '../scripts/check-dependency-audit.js';
import {npmEntries,pythonEntries,queries,evaluateBatch,checkDependencyManifestCoverage,supplementalFindings,mergeFindings,checkManifestLock} from '../scripts/check-dependency-intelligence.js';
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
  for(const response of [{},{results:[]},{results:[null]},{results:[{next_page_token:'later'}]},{results:[{vulns:[{}]}]},{results:[{vulns:null}]}])assert.throws(()=>evaluateBatch(batch,response));
});

test('unreviewed dependency manifest paths fail closed',()=>{
  const expected=[...lockfiles,...lockfiles.map(path=>path.replace(/-lock\.json$/,'.json')),'.github/semgrep-requirements.txt','.github/workflows/semgrep.yml'];
  assert.doesNotThrow(()=>checkDependencyManifestCoverage(expected));
  assert.doesNotThrow(()=>checkDependencyManifestCoverage([...expected,'reviews/claude-opus-fase1-r5-evidence/fixtures/example/package.json']));
  for(const path of ['extra/package.json','extra/requirements.txt','extra/pyproject.toml','pnpm-lock.yaml','Dockerfile','go.mod','reviews/new/requirements.txt','reviews/new/package.json']){
    assert.throws(()=>checkDependencyManifestCoverage([...expected,path]),/scope changed/i);
  }
  assert.throws(()=>checkDependencyManifestCoverage(expected.filter(path=>path!=='website/package.json')),/scope changed/i);
  assert.throws(()=>checkDependencyManifestCoverage(expected.filter(path=>path!=='.github/semgrep-requirements.txt')),/hashed dependency lock must accompany/i);
});

test('supplemental upstream advisory blocks affected wcmatch even if OSV omits it',()=>{
  const item=version=>({package:{ecosystem:'PyPI',name:'wcmatch'},version});
  for(const version of ['8.5.2','11.2','12.0.4']){
    const result=supplementalFindings([item(version)]);
    assert.equal(result.length,1);
    assert.equal(result[0].id,'GHSA-5fhc-4v76-7q52');
    assert.equal(mergeFindings(result,result).length,1);
  }
  assert.deepEqual(supplementalFindings([item('13.0'),item('13.0.1')]),[]);
  assert.throws(()=>supplementalFindings([item('12.0.5')]));
  assert.throws(()=>supplementalFindings([item('13.0rc1')]));
  assert.deepEqual(supplementalFindings([{package:{ecosystem:'npm',name:'wcmatch'},version:'8.5.2'}]),[]);
});

test('baseline without Semgrep is supported, but a partial Semgrep introduction is rejected',()=>{
 const expected=[...lockfiles,...lockfiles.map(path=>path.replace(/-lock\.json$/,'.json'))];
 assert.doesNotThrow(()=>checkDependencyManifestCoverage(expected));
 assert.throws(()=>checkDependencyManifestCoverage([...expected,'.github/workflows/semgrep.yml']));
 assert.throws(()=>checkDependencyManifestCoverage([...expected,'.github/semgrep-requirements.txt']));
});
test('manifest and lock root must agree on direct dependency declarations',()=>{
 const lock={lockfileVersion:3,packages:{'':{dependencies:{example:'1.2.3'}}}};
 assert.doesNotThrow(()=>checkManifestLock({dependencies:{example:'1.2.3'}},lock));
 assert.throws(()=>checkManifestLock({dependencies:{example:'1.2.4'}},lock));
 assert.throws(()=>checkManifestLock({optionalDependencies:{other:'1.0.0'},dependencies:{example:'1.2.3'}},lock));
});

test('isolated fuzz dependencies enter both manifest coverage and advisory queries', () => {
  const paths = [...lockfiles, ...lockfiles.map(path => path.replace(/-lock\.json$/, '.json'))];
  assert.doesNotThrow(() => checkDependencyManifestCoverage(paths));
  assert.throws(() => checkDependencyManifestCoverage(paths.filter(path => path !== 'reference/fuzz/package.json')), /scope changed/);
  assert.throws(() => checkDependencyManifestCoverage(paths.filter(path => path !== 'reference/fuzz/package-lock.json')), /scope changed/);
  const manifest = JSON.parse(readFileSync(new URL('../reference/fuzz/package.json', import.meta.url), 'utf8'));
  const lock = JSON.parse(readFileSync(new URL('../reference/fuzz/package-lock.json', import.meta.url), 'utf8'));
  assert.equal(manifest.private, true);
  checkManifestLock(manifest, lock);
  assert.deepEqual(queries(npmEntries(lock, 'reference/fuzz/package-lock.json')), [
    {package:{ecosystem:'npm',name:'fast-check'},version:'4.11.0'},
    {package:{ecosystem:'npm',name:'pure-rand'},version:'8.4.2'}
  ]);
});
