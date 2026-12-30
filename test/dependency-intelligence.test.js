import {test} from 'node:test';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import {lockfiles} from '../scripts/check-dependency-audit.js';
import {bundledEntries,npmEntries,pythonEntries,queries,evaluateBatch,checkDependencyManifestCoverage,supplementalFindings,mergeFindings,checkManifestLock,buildArchiveEntries,classifyFindings,npmCandidateEntries,pythonCandidateEntries} from '../scripts/check-dependency-intelligence.js';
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

test('reviewed build archive identities enter OSV scope and pin drift fails closed', () => {
  const typed = readFileSync(new URL('../scripts/preview-typed-consumer.sh', import.meta.url), 'utf8');
  const bootstrap = readFileSync(new URL('../scripts/preview-npm12.sh', import.meta.url), 'utf8');
  const entries = buildArchiveEntries(typed, bootstrap);
  assert.deepEqual(queries(entries), [
    {package:{ecosystem:'npm',name:'@types/node'},version:'22.15.3'},
    {package:{ecosystem:'npm',name:'undici-types'},version:'6.21.0'},
    {package:{ecosystem:'npm',name:'npm'},version:'12.2.3'}
  ]);
  assert.ok(entries.every(entry => entry.licenseReview === true));
  for (const [a,b] of [
    [typed.replace('22.15.3.tgz','22.15.4.tgz'),bootstrap],
    [typed.replace('sha512-lX7','sha512-AAA'),bootstrap],
    [typed + "\nfetch_archive 'unexpected' x y\n",bootstrap],
    [typed,bootstrap.replace('npm-12.2.3.tgz','npm-12.2.4.tgz')],
    [typed,bootstrap.replace('a2f98d45','deadbeef')],
    [typed,bootstrap + "\ncurl https://example.invalid/file\n"]
  ]) assert.throws(() => buildArchiveEntries(a,b), /Unreviewed/);
});

const inventory = JSON.parse(readFileSync(new URL('../scripts/npm-bundle.json', import.meta.url), 'utf8'));
test('bootstrap keeps nested and scoped evidence but queries each exact identity once', () => {
  const entries = bundledEntries(inventory);
  assert.equal(entries.length, 147);
  assert.equal(new Set(entries.map(entry => entry.source)).size, 147);
  assert.equal(queries(entries).length, 144);
  assert.ok(entries.some(entry => entry.source.endsWith('/@npmcli/agent/node_modules/agent-base/package.json')));
  for (const [name, version] of [['glob','13.0.6'], ['tar','7.5.22'], ['minimatch','10.2.5']]) {
    const entry = entries.find(item => item.package.name === name);
    assert.equal(entry.version, version);
    assert.equal(entry.package.ecosystem, 'npm');
    assert.equal(entry.licenseReview, true);
  }
});

test('archive changes and inventory omissions, substitutions or duplicates stop SCA', () => {
  assert.throws(() => bundledEntries({...inventory, archiveSha512:'0'.repeat(128)}), /archive mismatch/);
  for (const mutate of [
    rows => rows.pop(),
    rows => rows.push(rows[0]),
    rows => { rows[0].version = '0.0.0'; },
    rows => { rows[0].manifestSha256 = 'a'.repeat(64); },
    rows => { rows[0].path = rows[1].path; }
  ]) {
    const changed = structuredClone(inventory);
    mutate(changed.manifests);
    assert.throws(() => bundledEntries(changed), /Unreviewed npm bundle/);
  }
});

test('historical source findings remain visible and fail closed if active, new or malicious',()=>{
  const original={package:{ecosystem:'npm',name:'tar'},version:'7.5.22'};
  const replacement={package:{ecosystem:'npm',name:'tar'},version:'7.5.23'};
  const old={...original,id:'GHSA-25mm-r35j-6hgm',kind:'known-advisory'};
  const unexpected={...old,id:'GHSA-unreviewed'};
  const malicious={...old,id:'MAL-new',kind:'malicious-package'};
  const a=classifyFindings([old,unexpected,malicious],[replacement],[original]);
  assert.equal(a.historicalInputFindings.length,1);
  assert.deepEqual(a.blocking,[unexpected,malicious]);
  assert.deepEqual(classifyFindings([old],[original],[original]).blocking,[old]);
  assert.deepEqual(classifyFindings([old],[replacement],[]).blocking,[old]);
});

// EN: Advisories published on 2026-12-29 concern the tar bundled upstream, which the reconstructed npm replaces.
// PT: Avisos publicados em 2026-12-29 sobre o tar original, substituído no npm reconstruído.
test('tar advisories of 2026-12-29 stay historical only while the replaced version is inactive',()=>{
  const config=JSON.parse(readFileSync(new URL('../scripts/toolchain-candidate/npm-inputs.json',import.meta.url),'utf8'));
  const tar=version=>({package:{ecosystem:'npm',name:'tar'},version});
  const original=tar('7.5.22'), active=tar(config.packages['node_modules/tar'].version);
  assert.equal(active.version,'8.2.3');
  const ids=[
    'GHSA-2h56-6pjq-xv8m', 'GHSA-5mp5-f8vr-fwgg', 'GHSA-5vw7-xqq4-x9hg',
    'GHSA-8282-h5g3-523j', 'GHSA-844h-fxvq-x544', 'GHSA-9pfw-68pj-348w',
    'GHSA-fv35-hr65-fh5c', 'GHSA-hjrx-998g-jwmr', 'GHSA-p4w4-63wp-74wq',
    'GHSA-qm2x-gh7j-rqqf'
  ];
  const found=(entry,kind='known-advisory')=>ids.map(id=>({...entry,id,kind}));
  const recorded=classifyFindings(found(original),[active],[original]);
  assert.deepEqual(recorded.blocking,[]);
  assert.deepEqual(recorded.historicalInputFindings.map(f=>f.id),ids);
  assert.deepEqual(classifyFindings(found(original),[active,original],[original]).blocking,found(original));
  assert.deepEqual(classifyFindings(found(active),[active],[original]).blocking,found(active));
  assert.deepEqual(classifyFindings(found(original,'malicious-package'),[active],[original]).blocking,found(original,'malicious-package'));
});

// EN: This advisory covers the replaced tar and also blocked the earlier active version, so only 7.5.22 may be historical.
// PT: Este aviso cobre o tar substituído e também bloqueou a versão ativa anterior; só a 7.5.22 pode ser histórica.
test('GHSA-q375-c72j-q2hj is historical only for the replaced tar 7.5.22',()=>{
  const finding=(version,kind='known-advisory')=>({package:{ecosystem:'npm',name:'tar'},version,id:'GHSA-q375-c72j-q2hj',kind});
  const original=finding('7.5.22'), previous=finding('8.1.9'), active=finding('8.2.3');
  const recorded=classifyFindings([original],[active],[original]);
  assert.deepEqual(recorded.blocking,[]);
  assert.deepEqual(recorded.historicalInputFindings.map(f=>f.id),['GHSA-q375-c72j-q2hj']);
  assert.deepEqual(classifyFindings([original],[original],[original]).blocking,[original]);
  assert.deepEqual(classifyFindings([previous],[active],[original,previous]).blocking,[previous]);
  const malicious=finding('7.5.22','malicious-package');
  assert.deepEqual(classifyFindings([malicious],[active],[original]).blocking,[malicious]);
});

test('installed Python candidate must exactly match the reviewed lock and provenance',()=>{
  const baseline=readFileSync(new URL('../.github/semgrep-requirements.txt',import.meta.url),'utf8');
  const versions=new Map([['semgrep','1.189.0+cryptobridge.1'],['mcp','1.30.0'],['wcmatch','13.0.1']]);
  const installed={distributions:[...pythonEntries(baseline).map(e=>[e.package.name,versions.get(e.package.name)??e.version]),['pip','26.3']],
    semgrepProvenance:{status:'experimental-scan-only',upstreamName:'semgrep',upstreamVersion:'1.189.0',
      upstreamWheelSha256:'9e811f0c93b0ca03a3c7400aa9ba9626ff665ca077172070a0d0f97c45f88739',variantVersion:versions.get('semgrep')}};
  assert.equal(queries(pythonCandidateEntries(structuredClone(installed),baseline)).length,69);
  for(const modify of [
    x=>x.distributions.pop(),
    x=>x.distributions.push(['unreviewed','1.2.3']),
    x=>{x.distributions.find(x=>x[0]==='mcp')[1]='1.29.0';},
    x=>{x.semgrepProvenance.upstreamVersion='other';}
  ]) {
    const changed=structuredClone(installed);modify(changed);
    assert.throws(()=>pythonCandidateEntries(changed,baseline));
  }
  assert.throws(()=>pythonCandidateEntries(installed,baseline+'\n'));
});

test('npm candidate cannot claim a reviewed tree with an incomplete identity inventory',()=>{
  const config=JSON.parse(readFileSync(new URL('../scripts/toolchain-candidate/npm-inputs.json',import.meta.url),'utf8'));
  assert.throws(()=>npmCandidateEntries({status:'experimental-only',tree:config.expectedTree,
    identities:[{name:'npm',version:config.npm.variantVersion}]},config),/Unreviewed reconstructed npm inventory/);
});

test('website WebKit reference is isolated, exactly pinned and covered by advisory queries', () => {
  const base = '../reference/website-webkit/';
  const manifest = JSON.parse(readFileSync(new URL(base + 'package.json', import.meta.url), 'utf8'));
  const locked = JSON.parse(readFileSync(new URL(base + 'package-lock.json', import.meta.url), 'utf8'));
  assert.deepEqual(manifest.dependencies, { 'playwright-core': '1.66.1' });
  assert.doesNotThrow(() => checkManifestLock(manifest, locked));
  assert.ok(queries(npmEntries(locked)).some(entry => entry.package.name === 'playwright-core' && entry.version === '1.66.1'));
  const paths = [...lockfiles, ...lockfiles.map(path => path.replace(/-lock\.json$/, '.json'))];
  assert.throws(() => checkDependencyManifestCoverage(paths.filter(path => path !== 'reference/website-webkit/package.json')), /scope changed/);
});

test('Promzard original advisory remains visible; active variant findings and malware always block',()=>{
  const original={package:{ecosystem:'npm',name:'promzard'},version:'4.0.0'};
  const variant={...original,version:'4.0.0+cryptobridge.1'};
  const advisory={...original,id:'GHSA-fc4x-77cm-c82f',kind:'known-advisory'};
  const active={...advisory,version:variant.version};
  const unknown={...advisory,id:'GHSA-new'};
  const malware={...advisory,id:'MAL-new',kind:'malicious-package'};
  const result=classifyFindings([advisory,active,unknown,malware],[variant],[original]);
  assert.equal(result.historicalInputFindings.length,1);
  assert.deepEqual(result.blocking,[active,unknown,malware]);
  assert.deepEqual(classifyFindings([advisory],[original],[original]).blocking,[advisory]);
});

test('replaced selector parser advisory remains visible and active or unknown findings block', () => {
  const original={package:{ecosystem:'npm',name:'postcss-selector-parser'},version:'7.1.6'};
  const updated={...original,version:'7.1.8'};
  const advisory={...original,id:'GHSA-67xj-gfww-g738',kind:'known-advisory'};
  const unknown={...advisory,id:'GHSA-not-reviewed'};
  const malware={...advisory,id:'MAL-new',kind:'malicious-package'};
  const result=classifyFindings([advisory,unknown,malware],[updated],[original]);
  assert.equal(result.historicalInputFindings.length,1);
  assert.deepEqual(result.blocking,[unknown,malware]);
  assert.deepEqual(classifyFindings([advisory],[original],[original]).blocking,[advisory]);
  assert.deepEqual(classifyFindings([{...advisory,version:updated.version}],[updated],[original]).blocking,[{...advisory,version:updated.version}]);
});
