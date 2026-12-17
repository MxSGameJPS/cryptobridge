import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const root='reviews/osps-public-0.1.0';
const read=name=>readFileSync(root+'/'+name);
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const checkpoint=JSON.parse(read('portal-vendor-verified-checkpoint.json'));
const original=read('portal.public.run6.draft.sbom.json');
assert.equal(sha(original),checkpoint.draftSha256);
const draft=JSON.parse(original);
const refined=JSON.parse(read('portal.public.refined.draft.sbom.json'));
const proof=JSON.parse(read('portal-vendor-source-verified.json'));
const correlation=JSON.parse(read('portal-output-parts-run6.json'));
const candidates=JSON.parse(read('portal-vendor-source-candidates.json'));
assert.equal(proof.graphSha256,correlation.graphSha256);
assert.equal(proof.graphSha256,draft.metadata.properties.find(p=>p.name==='cryptobridge:graph-sha256').value);
assert.equal(proof.sourceRevision,candidates.sourceRevision);
assert.equal(correlation.matchedOutputs,9);
assert.equal(correlation.withNonzeroParts,9);
assert.equal(proof.packages.length,5);
assert.equal(proof.packages.reduce((n,p)=>n+p.files.length,0),14);
const prop=(name,value)=>({name:'cryptobridge:'+name,value:String(value)});
const expected=structuredClone(draft);
expected.version=2;
const vendors=expected.components.filter(c=>c.type==='library'&&c.properties.some(p=>p.name==='cryptobridge:identity-kind'&&p.value==='vendored'));
assert.equal(vendors.length,5);
for(const c of vendors){
 const p=proof.packages.find(p=>p.name===c.name),declared=candidates.observations.find(x=>x.name===c.name);
 assert.ok(p&&declared);
 assert.equal(p.versionCandidate,declared.version);
 assert.equal(p.status,'upstream-release-source-corroborated');
 assert.ok(p.files.length&&p.files.every(f=>f.status==='exact-upstream-release-file'&&f.installedSha256===f.upstreamSha256));
 assert.match(p.archiveSha256,/^[a-f0-9]{64}$/);
 assert.deepEqual([...new Set(p.files.flatMap(f=>f.outputs))].sort(),c.properties.filter(p=>p.name==='cryptobridge:observed-output').map(p=>'src/.vercel/output/static/'+p.value).sort());
 const status=c.properties.find(p=>p.name==='cryptobridge:version-status');
 if(p.originalNpmByteMatch){
  assert.ok(p.files.every(f=>['exact-original','exact-documented-require-rewrite'].includes(f.npmMatch)));
  c.version=p.versionCandidate;
  status.value='corroborated-original-npm-files-with-documented-rewrites';
 }else{
  assert.equal(c.name,'process');
  status.value='upstream-declared-input-version-transformed-content';
  c.properties.push(prop('declared-source-version',p.versionCandidate));
 }
 c.properties.push(prop('upstream-release-revision',proof.sourceRevision),prop('source-input-archive-sha256',p.archiveSha256),prop('source-file-count',p.files.length));
}
expected.metadata.properties.find(p=>p.name==='cryptobridge:limitations').value='Not exhaustive; Process version is a declared upstream input, not a direct original npm byte match; project/generated/unresolved parts remain and no dependency edges inferred.';
expected.metadata.properties.push(prop('source-evidence-run',49975930275));
assert.deepEqual(refined,expected);
assert.equal(refined.compositions[0].aggregate,'incomplete');
assert.equal(refined.metadata.properties.find(p=>p.name==='cryptobridge:status').value,'research-draft-not-adopted');
assert.equal(refined.components.filter(c=>c.type==='file').length,61);
assert.equal(refined.components.filter(c=>c.type==='library'&&c.version).length,6);
console.log(JSON.stringify({files:61,libraries:7,versionedLibraries:6,unresolvedVersion:'process',composition:'incomplete',sha256:sha(read('portal.public.refined.draft.sbom.json'))}));
