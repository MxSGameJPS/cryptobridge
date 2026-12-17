import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, resolve } from 'node:path';
import { checkArchives, verifySignedBytes } from './public-release-manifest.js';
const dir=resolve(process.argv[2]);
const manifestBytes=readFileSync('reviews/public-release-manifest-0.1.0-unsigned.json');
const sig=JSON.parse(readFileSync('reviews/public-release-signature-0.1.0.json','utf8'));
const expectedFingerprint='67adabb82e3f8f0044de076ddce1e1dd876f694b6b0d8450b5f1d9da7b4829aa';
verifySignedBytes(manifestBytes,Buffer.from(sig.signature,'base64'),sig.publicKeyPem,expectedFingerprint,readFileSync(join(dir,'public-release-manifest.json')));
const expected=JSON.parse(manifestBytes);
const read=name=>readFileSync(join(dir,name));
checkArchives(expected.packages,read);
const hash=(alg,data,encoding='hex')=>createHash(alg).update(data).digest(encoding);
const list=data=>execFileSync('tar',['-tzf','-'],{input:data,timeout:15000,maxBuffer:4*1024*1024}).toString('utf8').trim().split('\n').sort();
const manifest=data=>JSON.parse(execFileSync('tar',['-xOzf','-','--','package/package.json'],{input:data,timeout:15000,maxBuffer:1024*1024}));
const dependency=read('typescript-5.8.3.tgz');
assert.equal(hash('sha512',dependency,'base64'),'p1diW6TqL9L07nNxvRMM7hMMw4c5XOo/1ibL4aAIGmSAt9slTE1Xgw5KWuof2uTOvCg9BY7ZRi+GaF+7sfgPeQ==');
const dm=manifest(dependency);
assert.equal(dm.name,'typescript');assert.equal(dm.version,'5.8.3');assert.equal(dm.license,'Apache-2.0');
assert.deepEqual(dm.dependencies??{},{});
const component=(m,data)=>({type:'library','bom-ref':'pkg:npm/'+m.name+'@'+m.version,name:m.name,version:m.version,purl:'pkg:npm/'+m.name+'@'+m.version,licenses:[{license:{id:m.license}}],hashes:[{alg:'SHA-256',content:hash('sha256',data)},{alg:'SHA-512',content:hash('sha512',data)}]});
const runtimeFiles=['LICENSE','NOTICE','README.md','SECURITY.md','doc/language.js','doc/runtime.html','doc/styles.css','index.d.ts','index.js','package.json','packages/bridge/index.d.ts','packages/bridge/index.js','packages/providers/index.d.ts','packages/providers/index.js','packages/providers/node.d.ts','packages/providers/node.js'].map(x=>'package/'+x).sort();
for(const asset of expected.packages){
  const data=read(asset.filename);const m=manifest(data);const files=list(data);
  assert.equal(m.name,asset.name);assert.equal(m.version,asset.version);assert.equal(m.license,'Apache-2.0');assert.notEqual(m.private,true);
  const isRuntime=m.name==='cryptobridge-runtime-research';
  for(const field of ['optionalDependencies','peerDependencies','bundleDependencies','bundledDependencies'])assert.deepEqual(m[field]??{},{});
  assert.deepEqual(m.dependencies??{},isRuntime?{}:{typescript:'5.8.3'});
  if(isRuntime)assert.deepEqual(files,runtimeFiles);else assert.equal(files.length,129);
  const root=component(m,data),components=isRuntime?[]:[component(dm,dependency)];
  const props=[{name:'cryptobridge:release-identity',value:asset.filename},{name:'cryptobridge:scope',value:'Exact public archive and verified declared npm dependency; excludes host, build tools and native providers'}];
  const meta={component:root,properties:props};
  const bom={bomFormat:'CycloneDX',specVersion:'1.6',version:1,metadata:meta,components,dependencies:[{ref:root['bom-ref'],dependsOn:components.map(c=>c['bom-ref'])},...components.map(c=>({ref:c['bom-ref'],dependsOn:[]}))]};
  const id=isRuntime?'runtime':'toolkit';
  writeFileSync(join(dir,id+'.public.sbom.json'),JSON.stringify(bom,null,2)+'\n');
  const vex=JSON.parse(readFileSync('reviews/osps-vex-'+id+'-0.1.0.json','utf8'));
  vex.metadata.properties=[{name:'cryptobridge:assessment-status',value:'evidence refreshed against exact verified public archive; maintainer adoption pending'},{name:'cryptobridge:notice',value:'https://github.com/MxSGameJPS/CryptoBridge/issues/20'}];
  if(isRuntime){
    for(const v of vex.vulnerabilities){v.analysis.detail='Exact authenticated Runtime archive matches the 16-file allowlist; Toolkit inventory code is absent.';}
    vex.vulnerabilities.push({id:'CWE-367-23',analysis:{state:'not_affected',justification:'code_not_present',detail:'Exact authenticated Runtime archive contains no Toolkit scanner or source reader.'},affects:[{ref:root['bom-ref'],versions:[{version:m.version,status:'unaffected'}]}]});
  }
  writeFileSync(join(dir,id+'.public.vex.json'),JSON.stringify(vex,null,2)+'\n');
  writeFileSync(join(dir,id+'.public.files.json'),JSON.stringify(files,null,2)+'\n');
  console.log(JSON.stringify({name:m.name,version:m.version,files:files.length,dependencies:components.length,vexRecords:vex.vulnerabilities.length}));
}
