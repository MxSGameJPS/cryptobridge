import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { dirname, join, resolve, basename } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runtimeVersion } from './runtime-package.js';
import { canonicalDirectory, outside, readEvidence, digest, integrity, inventory, snapshot, git, readJson, writeRecord, sha1Pattern } from './preview-evidence-files.js';

const schemaVersion = '1.0';
const repository = 'MxSGameJPS/cryptobridge';
const workflow = '.github/workflows/ci.yml';
const toolkit = 'cryptobridge-research', runtime = 'cryptobridge-runtime-research';
const evidenceName = 'build-evidence.json';
const copiedDirs = ['packages','policies','doc'];
const requiredSources = [
  workflow, '.gitattributes', 'package.json', 'package-lock.json', 'index.js', 'index.d.ts',
  'README.md', 'SECURITY.md', 'LICENSE', 'NOTICE',
  'scripts/preview-pack.sh', 'scripts/preview-digests.js', 'scripts/preview-provenance.js',
  'scripts/preview-files.js', 'scripts/preview-typed-consumer.sh', 'scripts/preview-npm12.sh',
  'scripts/runtime-package.js', 'scripts/import-footprint.js', 'scripts/preview-build-evidence.js',
  'scripts/preview-evidence-files.js', 'test/fixtures/runtime-types.mts.txt', 'test/fixtures/webcrypto-types.mts.txt',
  'reference/agents/modern-sdk-package.json', 'reference/agents/modern-sdk-package-lock.json',
  'reference/agents/modern-sdk-check.js', 'reference/agents/modern-sdk-lock.js'
];
const requiredReports = [
  'SHA256SUMS','archive-digests.json','capabilities.json','commit.txt','import-footprint.json',
  'mcp-installed-result.json','pack.json','package-files.txt','preview-provenance.json',
  'runtime-files.json','runtime-pack.json','runtime-package-files.txt','runtime-size.json',
  'size.json','toolkit-files.json','typed-consumer-integrity.json','typescript-files.json',
  'npm12/SHA256SUMS','npm12/investigative-budget.json','npm12/node-version.txt',
  'npm12/npm-bootstrap.sha512','npm12/npm-version.txt','npm12/runtime-canonical-files.json',
  'npm12/runtime-dependencies.json','npm12/runtime-files.json','npm12/runtime-pack.json',
  'npm12/strict-budget.json','npm12/toolkit-canonical-files.json','npm12/toolkit-dependencies.json',
  'npm12/toolkit-files.json','npm12/toolkit-pack.json'
];
const platforms = ['ubuntu-latest-24','windows-latest-22','windows-latest-24','macos-latest-22','macos-latest-24'];
const flags = { externalMaterialsComplete:false, independentSignatureVerified:false, attestationVerified:false, publicationAuthorized:false };

export function sourceIdentity(root) {
  root = canonicalDirectory(root);
  assert.equal(resolve(git(root, 'rev-parse', '--show-toplevel')), root);
  const commit = git(root, 'rev-parse', 'HEAD'), tree = git(root, 'rev-parse', 'HEAD^{tree}');
  assert.match(commit, sha1Pattern);
  assert.match(tree, sha1Pattern);
  assert.equal(git(root, 'status', '--porcelain=v1', '--untracked-files=all'), '', 'Checkout not clean');
  const entries = git(root, 'ls-tree', '-r', '-z', 'HEAD').split('\0').filter(Boolean).map(line => {
    const tab = line.indexOf('\t');
    const [mode,type,blob] = line.slice(0,tab).split(' ');
    return { mode,type,blob,path:line.slice(tab+1) };
  }).filter(entry => requiredSources.includes(entry.path) || copiedDirs.some(dir => entry.path.startsWith(dir + '/')));
  assert.ok(entries.length <= 2048);
  for (const required of requiredSources) assert.ok(entries.some(entry => entry.path === required), 'Missing source: ' + required);
  for (const dir of copiedDirs) {
    const expected = entries.filter(entry => entry.path.startsWith(dir + '/')).map(entry => entry.path.slice(dir.length + 1)).sort();
    assert.ok(expected.length);
    assert.deepEqual(inventory(join(root,dir)), expected, 'Copied source inventory differs: ' + dir);
  }
  let total = 0;
  const inputs = entries.sort((a,b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0).map(({mode,type,blob,path}) => {
    assert.ok(type === 'blob' && ['100644','100755'].includes(mode));
    assert.match(blob, sha1Pattern);
    const bytes = readEvidence(root,path,Math.min(64 * 1024 * 1024,32 * 1024 * 1024 - total));
    total += bytes.length;
    assert.equal(createHash('sha1').update('blob ' + bytes.length + '\0').update(bytes).digest('hex'),blob,'Source bytes differ: ' + path);
    return { ...digest(path,bytes), gitBlob:blob,mode };
  });
  return { commit,tree,inputs };
}

export function invocationFrom(root, env, event, source) {
  assert.equal(env.GITHUB_ACTIONS,'true');
  assert.equal(env.GITHUB_REPOSITORY,repository);
  assert.equal(event.repository?.full_name,repository);
  assert.equal(env.GITHUB_SHA,source.commit);
  assert.equal(env.GITHUB_JOB,'package-preview');
  assert.match(env.GITHUB_RUN_ID,/^[1-9][0-9]{0,19}$/);
  assert.match(env.GITHUB_RUN_ATTEMPT,/^[1-9][0-9]{0,5}$/);
  assert.equal(env.GITHUB_WORKFLOW_REF, repository + '/' + workflow + '@' + env.GITHUB_REF);
  const eventName = env.GITHUB_EVENT_NAME;
  let pullRequest = null;
  if (eventName === 'push') {
    assert.equal(env.GITHUB_REF,'refs/heads/main');
    assert.equal(event.ref,env.GITHUB_REF);
    assert.equal(event.after,source.commit);
  } else {
    assert.equal(eventName,'pull_request');
    const pr = event.pull_request;
    assert.ok(Number.isSafeInteger(event.number) && event.number > 0);
    assert.equal(env.GITHUB_REF,'refs/pull/' + event.number + '/merge');
    assert.equal(pr.base.ref,'main');
    assert.equal(pr.head.repo.full_name,repository);
    assert.equal(pr.base.repo.full_name,repository);
    assert.match(pr.head.sha,sha1Pattern);
    assert.match(pr.base.sha,sha1Pattern);
    // EN: Raw commit headers retain parents in a shallow Actions checkout.
    // ES: Las cabeceras del commit conservan los padres en un checkout superficial.
    // PT: Os cabeçalhos do commit preservam os pais em um checkout raso.
    const headers = git(root,'cat-file','-p','HEAD').split('\n\n',1)[0];
    const parents = [...headers.matchAll(/^parent ([a-f0-9]{40})$/gm)].map(match=>match[1]);
    assert.deepEqual(parents,[pr.base.sha,pr.head.sha],'Unexpected PR merge checkout parents');
    pullRequest = { number:event.number,headSha:pr.head.sha,baseSha:pr.base.sha };
  }
  return { repository,workflow,event:eventName,ref:env.GITHUB_REF,runId:env.GITHUB_RUN_ID,
    attempt:env.GITHUB_RUN_ATTEMPT,job:env.GITHUB_JOB,checkoutSha:source.commit,pullRequest };
}

function readInvocation(root, source) {
  const path = resolve(process.env.GITHUB_EVENT_PATH);
  const event = readJson(dirname(path),basename(path));
  return invocationFrom(root,process.env,event,source);
}

function effectiveToolchain() {
  const npm = execFileSync('npm',['--version'],{encoding:'utf8',timeout:15000}).trim();
  assert.match(npm,/^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$/);
  return { node:process.version,npm,platform:process.platform,arch:process.arch,
    openssl:process.versions.openssl };
}

export function capture(root, invocation, toolchain) {
  const source = sourceIdentity(root);
  assert.equal(invocation.checkoutSha,source.commit);
  return { schemaVersion,kind:'package-preview-capture',source,invocation,toolchain,
    startedAt:new Date().toISOString() };
}

function packageIdentities(root) {
  const manifest = readJson(root,'package.json');
  assert.equal(manifest.name,toolkit);
  assert.equal(manifest.private,true);
  assert.equal(manifest.publishConfig,undefined);
  assert.match(manifest.version,/^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$/);
  return [[toolkit,manifest.version],[runtime,runtimeVersion]].map(([name,version])=>({name,version,path:name+'-'+version+'.tgz'}));
}

function checksumText(subjects) {
  return subjects.map(entry=>entry.sha256+'  ./'+entry.path+'\n').join('');
}

function requireFileRecord(root,path,entry) {
  const report = readJson(root,path);
  assert.equal(report.status,'verified-file-equality');
  assert.equal(report.archiveSha256,entry.sha256);
  assert.equal(report.archiveIntegrity,integrity(entry));
  assert.equal(report.publicationAuthorized,false);
  assert.equal(report.independentSignatureVerified,false);
}

export function inspectPreview(root, out, checkoutSha, comparison, parser, npm12Root) {
  const packages = packageIdentities(root);
  const expectedPaths = [...requiredReports,...packages.map(p=>p.path)].sort();
  assert.deepEqual(inventory(out),expectedPaths,'Unexpected or missing preview evidence files');
  const artifacts = snapshot(out,expectedPaths);
  const subjects = packages.map(p=>({...artifacts.find(a=>a.path===p.path),name:p.name,version:p.version}));
  const expected = Object.fromEntries(subjects.map(p=>[p.name,{version:p.version,sha256:p.sha256,integrity:integrity(p)}]));
  assert.deepEqual(readJson(out,'archive-digests.json'),expected);
  assert.deepEqual(comparison,{revision:checkoutSha,platforms,packages:expected},'Platform comparison differs');
  assert.equal(readEvidence(out,'commit.txt').toString('utf8'),checkoutSha+'\n');
  assert.equal(readEvidence(out,'SHA256SUMS').toString('utf8'),checksumText(subjects));
  for (const [index,kind] of ['toolkit','runtime'].entries()) {
    requireFileRecord(out,kind+'-files.json',subjects[index]);
    requireFileRecord(out,'npm12/'+kind+'-canonical-files.json',subjects[index]);
  }
  const lock = readJson(root,'package-lock.json').packages['node_modules/typescript'];
  const parserEntry = digest('typescript-'+lock.version+'.tgz',readEvidence(dirname(parser),basename(parser)));
  assert.equal(integrity(parserEntry),lock.integrity);
  requireFileRecord(out,'typescript-files.json',parserEntry);
  const provenance = readJson(out,'preview-provenance.json');
  assert.equal(provenance.status,'verified-lock-consistency');
  assert.equal(provenance.package.archiveSha256,subjects[0].sha256);
  assert.equal(provenance.package.archiveIntegrity,integrity(subjects[0]));
  const typed = readJson(out,'typed-consumer-integrity.json');
  assert.equal(typed.status,'verified-local-archive-lock');
  for (const entry of [...subjects, {name:'typescript',version:lock.version,sha512:parserEntry.sha512}]) {
    const reported = typed.packages.find(item=>item.name===entry.name);
    assert.deepEqual(reported,{name:entry.name,version:entry.version,integrity:integrity(entry)});
  }
  const mcp = readJson(out,'mcp-installed-result.json');
  assert.equal(mcp.revision,checkoutSha);
  assert.equal(mcp.archiveSha256,subjects[0].sha256);
  const sdkLock = digest('reference/agents/modern-sdk-package-lock.json',readEvidence(root,'reference/agents/modern-sdk-package-lock.json'));
  assert.equal(mcp.lockSha256,sdkLock.sha256);
  const npmScript = readEvidence(root,'scripts/preview-npm12.sh').toString('utf8');
  const versionPin = [...npmScript.matchAll(/^npm_archive="\$tool\/npm-([0-9]+\.[0-9]+\.[0-9]+)\.tgz"$/gm)];
  const hashPin = [...npmScript.matchAll(/^npm_integrity='([a-f0-9]{128})'$/gm)];
  assert.equal(versionPin.length,1,'Expected one npm bootstrap version pin');
  assert.equal(hashPin.length,1,'Expected one npm bootstrap hash pin');
  const npm12Version = versionPin[0][1];
  const bootstrap = digest('npm-'+npm12Version+'.tgz',readEvidence(npm12Root,'npm-tool/npm-'+npm12Version+'.tgz'));
  assert.equal(bootstrap.sha512,hashPin[0][1]);
  assert.equal(readEvidence(out,'npm12/npm-bootstrap.sha512').toString('utf8'),bootstrap.sha512+'  '+bootstrap.path+'\n');
  assert.equal(readEvidence(out,'npm12/npm-version.txt').toString('utf8'),npm12Version+'\n');
  const alternate = packages.map(p=>digest(p.path,readEvidence(npm12Root,'archives/'+p.path)));
  assert.equal(readEvidence(out,'npm12/SHA256SUMS').toString('utf8'),checksumText(alternate));
  for (const [index,kind] of ['toolkit','runtime'].entries()) requireFileRecord(out,'npm12/'+kind+'-files.json',alternate[index]);
  assert.deepEqual(snapshot(out,expectedPaths),artifacts,'Preview changed during inspection');
  assert.deepEqual(inventory(out),expectedPaths);
  return { subjects,artifacts,platformComparison:comparison,externalMaterials:{parser:parserEntry,npmBootstrap:bootstrap,npm12Archives:alternate,
    typedConsumerMaterialEvidence:'typed-consumer-integrity.json',mcpLock:sdkLock} };
}

export function finalize(root, out, start, invocation, toolchain, comparison, parser, npm12Root) {
  assert.equal(start.schemaVersion,schemaVersion);
  assert.equal(start.kind,'package-preview-capture');
  assert.ok(outside(root,out) && outside(out,root),'Preview must be externally staged');
  assert.deepEqual(sourceIdentity(root),start.source,'Source changed since capture');
  assert.deepEqual(invocation,start.invocation,'Invocation changed since capture');
  assert.deepEqual(toolchain,start.toolchain,'Toolchain changed since capture');
  const checked = inspectPreview(root,out,start.source.commit,comparison,parser,npm12Root);
  assert.deepEqual(sourceIdentity(root),start.source,'Source changed during finalization');
  return { schemaVersion,kind:'unsigned-package-preview-build-evidence',capture:start,recordedAt:new Date().toISOString(),
    ...checked,...flags };
}

export function verifyPreviewEvidence(out, record) {
  assert.equal(record.schemaVersion,schemaVersion);
  assert.equal(record.kind,'unsigned-package-preview-build-evidence');
  for (const [key,value] of Object.entries(flags)) assert.equal(record[key],value);
  assert.equal(record.capture.kind,'package-preview-capture');
  assert.equal(record.capture.schemaVersion,schemaVersion);
  assert.deepEqual(record.subjects.map(p=>p.name),[toolkit,runtime]);
  for (const p of record.subjects) {
    assert.match(p.version,/^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$/);
    assert.equal(p.path,p.name+'-'+p.version+'.tgz');
  }
  const expected = [...requiredReports,...record.subjects.map(p=>p.path)].sort();
  const paths = inventory(out).filter(path=>path!==evidenceName);
  assert.deepEqual(paths,expected,'Missing or unexpected preview file');
  assert.deepEqual(paths,record.artifacts.map(entry=>entry.path));
  assert.deepEqual(snapshot(out,paths),record.artifacts,'Preview bytes differ');
  for (const {name,version,...entry} of record.subjects) {
    assert.deepEqual(record.artifacts.find(a=>a.path===entry.path),entry,'Record subject differs');
    assert.deepEqual(readJson(out,'archive-digests.json')[name],{version,sha256:entry.sha256,integrity:integrity(entry)});
  }
  assert.deepEqual(inventory(out).filter(path=>path!==evidenceName),paths);
  return { status:'artifact-bytes-match',independentTrustEstablished:false };
}

function main(args) {
  const [command,rootArg,stateArg,outArg,parserArg,npm12Arg] = args;
  if (command === 'verify') {
    assert.equal(args.length,2);
    const out = canonicalDirectory(rootArg);
    console.log(JSON.stringify(verifyPreviewEvidence(out,readJson(out,evidenceName))));
    return;
  }
  const root = canonicalDirectory(rootArg), state = resolve(stateArg);
  assert.ok(outside(root,state),'Capture must be outside checkout');
  const source = sourceIdentity(root);
  const invocation = readInvocation(root,source), toolchain = effectiveToolchain();
  if (command === 'capture') {
    assert.equal(args.length,3);
    const start = capture(root,invocation,toolchain);
    writeRecord(state,start);
    console.log('Captured package preview inputs:',start.source.commit,start.source.inputs.length);
  } else {
    assert.equal(command,'finalize');
    assert.equal(args.length,6);
    const out = canonicalDirectory(outArg);
    assert.ok(outside(out,state),'Capture must be outside artifact directory');
    const start = readJson(dirname(state),basename(state));
    const record = finalize(root,out,start,invocation,toolchain,JSON.parse(process.env.EXPECTED_PREVIEW),resolve(parserArg),canonicalDirectory(npm12Arg));
    writeRecord(join(out,evidenceName),record);
    console.log(JSON.stringify(verifyPreviewEvidence(out,record)));
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) main(process.argv.slice(2));
