import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, unlinkSync, symlinkSync, linkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { sourceIdentity, invocationFrom, capture, finalize, verifyPreviewEvidence } from '../scripts/preview-build-evidence.js';
import { digest, integrity, writeRecord } from '../scripts/preview-evidence-files.js';
import { inspectNpmPreview } from '../scripts/preview-npm-materials.js';

const linux = { skip: process.platform !== 'linux' ? 'The evidence collector is used in the Ubuntu preview job' : false };
const sourceFiles = [
  '.github/workflows/ci.yml','.gitattributes','package.json','package-lock.json','index.js','index.d.ts','README.md','SECURITY.md','LICENSE','NOTICE',
  'scripts/preview-pack.sh','scripts/preview-digests.js','scripts/preview-provenance.js','scripts/preview-files.js','scripts/preview-typed-consumer.sh',
  'scripts/preview-npm12.sh','scripts/runtime-package.js','scripts/import-footprint.js','scripts/preview-build-evidence.js','scripts/preview-evidence-files.js','scripts/preview-npm-materials.js',
  'test/fixtures/runtime-types.mts.txt','test/fixtures/webcrypto-types.mts.txt','reference/agents/modern-sdk-package.json',
  'reference/agents/modern-sdk-package-lock.json','reference/agents/modern-sdk-check.js','reference/agents/modern-sdk-lock.js',
  'packages/core/index.js','policies/example.json','doc/index.html','.gitignore'
];
const reports = [
  'capabilities.json','commit.txt','archive-digests.json','SHA256SUMS','import-footprint.json','mcp-installed-result.json',
  'npm12/SHA256SUMS','npm12/investigative-budget.json','npm12/node-version.txt','npm12/npm-bootstrap.sha512',
  'npm12/npm-version.txt','npm12/runtime-canonical-files.json','npm12/runtime-dependencies.json','npm12/runtime-files.json',
  'npm12/runtime-pack.json','npm12/strict-budget.json','npm12/toolkit-canonical-files.json','npm12/toolkit-dependencies.json',
  'npm12/toolkit-files.json','npm12/toolkit-pack.json','pack.json','package-files.txt','preview-provenance.json','runtime-files.json',
  'runtime-pack.json','runtime-package-files.txt','runtime-size.json','size.json','toolkit-files.json','typed-consumer-integrity.json','typescript-files.json'
];
const repository='MxSGameJPS/cryptobridge';
const toolkit='cryptobridge-research', runtime='cryptobridge-runtime-research';
const parser=Buffer.from('synthetic parser bytes'), bootstrap=Buffer.from('synthetic npm bootstrap bytes');
const toolchain={node:'v24.24.0',npm:'11.21.3',platform:'linux',arch:'x64',openssl:'synthetic'};
const json=(path,value)=>writeFileSync(path,JSON.stringify(value)+'\n');
const run=(root,...args)=>execFileSync('git',['-C',root,...args],{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
function commit(root, message='fixture') {
  run(root,'add','.');
  run(root,'-c','user.name=Test','-c','user.email=test@example.invalid','-c','commit.gpgsign=false','commit','-qm',message);
  return run(root,'rev-parse','HEAD');
}

function fixture(t) {
  const base=mkdtempSync(join(tmpdir(),'cb-build-evidence-'));
  t.after(()=>rmSync(base,{recursive:true,force:true}));
  const root=join(base,'root'), out=join(base,'out'), npm12=join(base,'npm12');
  mkdirSync(root); mkdirSync(out); mkdirSync(npm12);
  mkdirSync(join(npm12,'archives')); mkdirSync(join(npm12,'npm-tool'));
  mkdirSync(join(out,'npm12'));
  run(root,'init','-q');
  for (const file of sourceFiles) {
    mkdirSync(dirname(join(root,file)),{recursive:true});
    writeFileSync(join(root,file),'fixture\n');
  }
  writeFileSync(join(root,'.gitignore'),'packages/core/ignored.js\n');
  json(join(root,'package.json'),{name:toolkit,version:'0.1.1',private:true});
  const parserEntry=digest('typescript-5.8.3.tgz',parser);
  json(join(root,'package-lock.json'),{packages:{'node_modules/typescript':{version:'5.8.3',integrity:integrity(parserEntry)}}});
  const bootstrapEntry=digest('npm-12.2.3.tgz',bootstrap);
  writeFileSync(join(root,'scripts/preview-npm12.sh'),'npm_archive="$tool/npm-12.2.3.tgz"\nnpm_integrity=\''+bootstrapEntry.sha512+'\'\n');
  const sha=commit(root);
  const source=sourceIdentity(root);
  const env={GITHUB_ACTIONS:'true',GITHUB_REPOSITORY:repository,GITHUB_SHA:sha,GITHUB_JOB:'package-preview',
    GITHUB_RUN_ID:'123',GITHUB_RUN_ATTEMPT:'1',GITHUB_REF:'refs/heads/main',
    GITHUB_WORKFLOW_REF:repository+'/.github/workflows/ci.yml@refs/heads/main',GITHUB_EVENT_NAME:'push'};
  const event={repository:{full_name:repository},ref:env.GITHUB_REF,after:sha};
  const invocation=invocationFrom(root,env,event,source);
  const start=capture(root,invocation,toolchain);
  for (const file of reports) writeFileSync(join(out,file),'{}\n');
  const packages=[[toolkit,'0.1.1'],[runtime,'0.1.0']].map(([name,version])=>{
    const path=name+'-'+version+'.tgz', bytes=Buffer.from(name+' synthetic archive');
    writeFileSync(join(out,path),bytes);
    return {...digest(path,bytes),name,version};
  });
  const alternate=packages.map(entry=>{
    const bytes=Buffer.from(entry.path+' synthetic alternate');
    writeFileSync(join(npm12,'archives',entry.path),bytes);
    return digest(entry.path,bytes);
  });
  const expected=Object.fromEntries(packages.map(p=>[p.name,{version:p.version,sha256:p.sha256,integrity:integrity(p)}]));
  const comparison={revision:sha,platforms:['ubuntu-latest-24','windows-latest-22','windows-latest-24','macos-latest-22','macos-latest-24'],packages:expected};
  json(join(out,'archive-digests.json'),expected);
  writeFileSync(join(out,'commit.txt'),sha+'\n');
  const sums=entries=>entries.map(entry=>entry.sha256+'  ./'+entry.path+'\n').join('');
  writeFileSync(join(out,'SHA256SUMS'),sums(packages));
  writeFileSync(join(out,'npm12/SHA256SUMS'),sums(alternate));
  const fileReport=entry=>({status:'verified-file-equality',archiveSha256:entry.sha256,archiveIntegrity:integrity(entry),
    independentSignatureVerified:false,publicationAuthorized:false});
  for (const [i,kind] of ['toolkit','runtime'].entries()) {
    json(join(out,kind+'-files.json'),fileReport(packages[i]));
    json(join(out,'npm12',kind+'-canonical-files.json'),fileReport(packages[i]));
    json(join(out,'npm12',kind+'-files.json'),fileReport(alternate[i]));
  }
  const parserPath=join(base,parserEntry.path);
  writeFileSync(parserPath,parser);
  json(join(out,'typescript-files.json'),fileReport(parserEntry));
  json(join(out,'preview-provenance.json'),{status:'verified-lock-consistency',package:{archiveSha256:packages[0].sha256,archiveIntegrity:integrity(packages[0])}});
  json(join(out,'typed-consumer-integrity.json'),{status:'verified-local-archive-lock',
    packages:[...packages,{name:'typescript',version:'5.8.3',sha512:parserEntry.sha512}].map(p=>({name:p.name,version:p.version,integrity:integrity(p)}))});
  json(join(out,'mcp-installed-result.json'),{revision:sha,archiveSha256:packages[0].sha256,
    lockSha256:createHash('sha256').update(readFileSync(join(root,'reference/agents/modern-sdk-package-lock.json'))).digest('hex')});
  writeFileSync(join(npm12,'npm-tool',bootstrapEntry.path),bootstrap);
  writeFileSync(join(out,'npm12/npm-bootstrap.sha512'),bootstrapEntry.sha512+'  '+bootstrapEntry.path+'\n');
  writeFileSync(join(out,'npm12/npm-version.txt'),'12.2.3\n');
  const finish=(overrides={})=>finalize(root,out,overrides.start??start,overrides.invocation??invocation,
    overrides.toolchain??toolchain,overrides.comparison??comparison,parserPath,npm12);
  return {base,root,out,npm12,source,start,invocation,env,event,comparison,packages,parserPath,finish};
}

test('collects exact source, subjects, and all existing synthetic evidence files without claiming trust',linux,t=>{
  const x=fixture(t);
  const result=x.finish();
  assert.equal(result.capture.source.inputs.length,30);
  assert.equal(result.artifacts.length,33);
  assert.equal(result.subjects.length,2);
  assert.equal(result.capture.source.commit,x.source.commit);
  assert.equal(result.externalMaterialsComplete,false);
  assert.equal(result.attestationVerified,false);
  assert.equal(result.publicationAuthorized,false);
  assert.equal(verifyPreviewEvidence(x.out,result).independentTrustEstablished,false);
  assert.ok(!JSON.stringify(result).includes(x.base));
  writeRecord(join(x.out,'build-evidence.json'),result);
  assert.throws(()=>writeRecord(join(x.out,'build-evidence.json'),result),/EEXIST/);
});
test('rejects an ignored file in a copied source directory',linux,t=>{
  const x=fixture(t);
  writeFileSync(join(x.root,'packages/core/ignored.js'),'ignored');
  assert.equal(run(x.root,'status','--porcelain'),'');
  assert.throws(()=>x.finish(),/Copied source inventory differs/);
});
test('rejects changed checkout, run context, or toolchain after capture',linux,t=>{
  const x=fixture(t);
  assert.throws(()=>x.finish({invocation:{...x.invocation,attempt:'2'}}),/Invocation changed/);
  assert.throws(()=>x.finish({toolchain:{...toolchain,npm:'12.2.3'}}),/Toolchain changed/);
  writeFileSync(join(x.root,'README.md'),'changed');
  commit(x.root,'new source');
  assert.throws(()=>x.finish(),/Source changed/);
});
test('push invocation checks actual SHA, workflow, event and job',linux,t=>{
  const x=fixture(t);
  for (const change of [{GITHUB_SHA:'a'.repeat(40)},{GITHUB_JOB:'other'},{GITHUB_WORKFLOW_REF:'fake'},{GITHUB_RUN_ID:'bad'}]) {
    assert.throws(()=>invocationFrom(x.root,{...x.env,...change},x.event,x.source));
  }
  assert.throws(()=>invocationFrom(x.root,x.env,{...x.event,after:'a'.repeat(40)},x.source));
});
test('PR invocation requires the actual merge parents and separates head from checkout',linux,t=>{
  const x=fixture(t);
  const base=x.source.commit,tree=x.source.tree;
  const makeCommit=(...args)=>run(x.root,'-c','user.name=Test','-c','user.email=test@example.invalid','-c','commit.gpgsign=false','commit-tree',tree,...args);
  const head=makeCommit('-p',base,'-m','head');
  const merged=makeCommit('-p',base,'-p',head,'-m','merge');
  run(x.root,'reset','--hard',merged);
  const source=sourceIdentity(x.root);
  const ref='refs/pull/24/merge';
  const env={...x.env,GITHUB_SHA:merged,GITHUB_REF:ref,GITHUB_WORKFLOW_REF:repository+'/.github/workflows/ci.yml@'+ref,GITHUB_EVENT_NAME:'pull_request'};
  const event={repository:{full_name:repository},number:24,pull_request:{
    head:{sha:head,repo:{full_name:repository}},base:{sha:base,ref:'main',repo:{full_name:repository}}}};
  const invocation=invocationFrom(x.root,env,event,source);
  assert.equal(invocation.checkoutSha,merged);
  assert.equal(invocation.pullRequest.headSha,head);
  assert.notEqual(invocation.pullRequest.headSha,invocation.checkoutSha);
  const shallow=join(x.base,'shallow');
  execFileSync('git',['clone','--depth','1',pathToFileURL(x.root).href,shallow],{stdio:'ignore'});
  assert.equal(run(shallow,'rev-parse','--is-shallow-repository'),'true');
  assert.deepEqual(invocationFrom(shallow,env,event,sourceIdentity(shallow)),invocation);
  assert.throws(()=>invocationFrom(x.root,env,{...event,pull_request:{...event.pull_request,head:{...event.pull_request.head,sha:base}}},source),/parents/);
  assert.throws(()=>invocationFrom(x.root,env,{...event,pull_request:{...event.pull_request,head:{...event.pull_request.head,repo:{full_name:'other/fork'}}}},source));
});
test('rejects missing or unexpected reports and altered platform comparison',linux,t=>{
  const x=fixture(t);
  assert.throws(()=>x.finish({comparison:{...x.comparison,revision:'a'.repeat(40)}}),/Platform comparison differs/);
  unlinkSync(join(x.out,'size.json'));
  assert.throws(()=>x.finish(),/Unexpected or missing/);
  writeFileSync(join(x.out,'size.json'),'{}');
  writeFileSync(join(x.out,'extra.tgz'),'extra');
  assert.throws(()=>x.finish(),/Unexpected or missing/);
});
test('rejects altered archive, canonical checksum, installed file report and parser archive',linux,t=>{
  const x=fixture(t);
  const path=join(x.out,x.packages[0].path);
  const original=readFileSync(path);
  writeFileSync(path,'tampered');
  assert.throws(()=>x.finish());
  writeFileSync(path,original);
  const report=join(x.out,'runtime-files.json'), originalReport=readFileSync(report);
  json(report,{status:'verified-file-equality',archiveSha256:'0'.repeat(64)});
  assert.throws(()=>x.finish());
  writeFileSync(report,originalReport);
  writeFileSync(x.parserPath,'tampered');
  assert.throws(()=>x.finish());
});
test('rejects alternate npm archive mismatch and altered bootstrap material',linux,t=>{
  const x=fixture(t);
  const alternate=join(x.npm12,'archives',x.packages[0].path), original=readFileSync(alternate);
  writeFileSync(alternate,'tampered');
  assert.throws(()=>x.finish());
  writeFileSync(alternate,original);
  writeFileSync(join(x.npm12,'npm-tool/npm-12.2.3.tgz'),'tampered');
  assert.throws(()=>x.finish());
});
test('rejects symlink, hardlink, path collision and positive trust claims',linux,t=>{
  const x=fixture(t);
  const record=x.finish();
  const report=join(x.out,'size.json'), original=readFileSync(report);
  unlinkSync(report); symlinkSync(join(x.out,'runtime-size.json'),report);
  assert.throws(()=>x.finish(),/Nonregular/);
  unlinkSync(report); linkSync(join(x.out,'runtime-size.json'),report);
  assert.throws(()=>x.finish(),/File limits/);
  unlinkSync(report); writeFileSync(report,original);
  writeFileSync(join(x.out,'SIZE.json'),'collision');
  assert.throws(()=>x.finish(),/case collision/);
  unlinkSync(join(x.out,'SIZE.json'));
  assert.throws(()=>verifyPreviewEvidence(x.out,{...record,attestationVerified:true}));
  assert.throws(()=>verifyPreviewEvidence(x.out,{...record,subjects:record.subjects.slice(1)}));
  writeFileSync(report,'changed');
  assert.throws(()=>verifyPreviewEvidence(x.out,record),/Preview bytes differ/);
});

test('workflow preserves existing checks and records capture before packing and finalization before upload',()=>{
  const ci=readFileSync(new URL('../.github/workflows/ci.yml',import.meta.url),'utf8');
  const job=ci.slice(ci.indexOf('\n  package-preview:'));
  const captureAt=job.indexOf('preview-build-evidence.js capture');
  const packAt=job.indexOf('bash scripts/preview-pack.sh');
  const checksAt=job.indexOf('scripts/preview-npm12.sh');
  const checksumAt=job.indexOf('sha256sum ./*.tgz > SHA256SUMS');
  const finalAt=job.indexOf('preview-build-evidence.js finalize');
  const verifyAt=job.indexOf('preview-build-evidence.js verify');
  const uploadAt=job.indexOf('actions/upload-artifact@');
  assert.ok(captureAt>=0 && captureAt<packAt && packAt<checksAt && checksAt<checksumAt &&
    checksumAt<finalAt && finalAt<verifyAt && verifyAt<uploadAt);
  assert.match(job,/needs:\s*\[.*preview-reproducibility\]/);
  assert.match(job,/persist-credentials: false/);
  assert.doesNotMatch(job,/id-token:\s*write|packages:\s*write|\bnpm\s+publish\b|if:\s*always\(\)/);
  const doc=readFileSync(new URL('../doc/contributing.html',import.meta.url),'utf8');
  assert.match(doc,/id="package-preview-build-evidence"/);
  assert.match(doc,/No SLSA level, independent attestation/);
});

test('binds reconstructed npm materials and rejects altered tree, inventory or version',linux,t=>{
  const x=fixture(t);
  const candidateDir=join(x.root,'scripts/toolchain-candidate');
  mkdirSync(candidateDir,{recursive:true});
  const builderPath=join(candidateDir,'build-npm.py');
  writeFileSync(builderPath,readFileSync(new URL('../scripts/toolchain-candidate/build-npm.py',import.meta.url)));
  const cache=join(x.npm12,'npm-cache'), tree=join(x.npm12,'npm-tool/package');
  mkdirSync(cache);mkdirSync(tree);
  const archive=digest('npm-12.2.3.tgz',bootstrap), replacement=digest('replacement.tgz',Buffer.from('synthetic replacement'));
  writeFileSync(join(cache,archive.sha512+'.tgz'),bootstrap);
  writeFileSync(join(cache,replacement.sha512+'.tgz'),'synthetic replacement');
  const version='12.2.3+cryptobridge.1';
  json(join(tree,'package.json'),{name:'npm',version});
  const row=digest('package.json',readFileSync(join(tree,'package.json')));
  const summary={files:1,sha256:createHash('sha256').update(JSON.stringify([['package.json','file',420,row.sha256]])).digest('hex')};
  const config={status:'experimental-only',npm:{version:'12.2.3',variantVersion:version,sha512:archive.sha512,
    url:'https://registry.npmjs.org/npm/-/npm-12.2.3.tgz'},packages:{'node_modules/replacement':{
      resolved:'https://registry.npmjs.org/replacement/-/replacement-1.0.0.tgz',integrity:integrity(replacement)}},expectedTree:summary};
  json(join(candidateDir,'npm-inputs.json'),config);
  const report={status:'experimental-only',tree:summary,identities:[{name:'npm',version,path:'package.json',manifestSha256:row.sha256}]};
  const reportPath=join(x.npm12,'npm-tool/inventory.json');
  json(reportPath,report);
  writeFileSync(join(x.root,'scripts/preview-npm12.sh'),'npm_integrity=\''+archive.sha512+'\'\npython3 "$root/scripts/toolchain-candidate/build-npm.py" "$work/npm-cache" "$tool" --download\n');
  const versionPath=join(x.out,'npm12/npm-version.txt');
  writeFileSync(versionPath,version+'\n');
  const result=inspectNpmPreview(x.root,x.out,x.npm12);
  assert.deepEqual(result.npmBootstrap,archive);
  assert.equal(result.npmCandidate.version,version);
  assert.deepEqual(result.npmCandidate.tree,summary);
  assert.equal(result.npmCandidate.sources.length,2);
  writeFileSync(versionPath,'12.2.3\n');
  assert.throws(()=>inspectNpmPreview(x.root,x.out,x.npm12));
  writeFileSync(versionPath,version+'\n');
  json(reportPath,{...report,identities:[]});
  assert.throws(()=>inspectNpmPreview(x.root,x.out,x.npm12),/identities differ/);
  json(reportPath,report);
  writeFileSync(join(tree,'package.json'),'tampered');
  assert.throws(()=>inspectNpmPreview(x.root,x.out,x.npm12));
  json(join(tree,'package.json'),{name:'npm',version});
  writeFileSync(join(cache,replacement.sha512+'.tgz'),'tampered');
  assert.throws(()=>inspectNpmPreview(x.root,x.out,x.npm12),/material hash mismatch/);
});
