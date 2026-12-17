import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,lstatSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {resolve,relative,sep,join} from 'node:path';
import {execFileSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
import {publicPath} from './portal-output-parts.js';

const root='reviews/osps-public-0.1.0';
const expectedRevision='22ab07987c4de8e903097dd651c3a8ee99816a2a';
const aliases={'react':'react-builtin','react-dom':'react-dom-builtin','react-server-dom-turbopack':'react-server-dom-turbopack','scheduler':'scheduler-builtin'};
const allowed=new Set([...Object.keys(aliases),'process']);
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');

export function vendorPath(source){
 if(typeof source!=='string'||source.length>4096)return null;
 const marker='/node_modules/next/dist/compiled/';
 const at=source.indexOf(marker);
 if(at<0)return null;
 const suffix=source.slice(at+marker.length);
 const m=/^([a-z0-9-]+)\/((?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+\.js)(?:\s+\[[^\]\r\n]{1,100}\](?:\s+\([A-Za-z0-9_-]{1,40}\))?)?$/.exec(suffix);
 if(!m||!allowed.has(m[1])||m[2].split('/').some(x=>x==='.'||x==='..'))return null;
 return {name:m[1],path:m[2]};
}
export function observedFiles(text,publicRecords){
 const files=new Map(),unresolved=new Set();
 const known=new Set(publicRecords.map(r=>r.path));
 let count=0;
 for(const line of text.split(/\r?\n/)){
  if(!line.trim())continue;
  assert.ok(++count<=200000);
  const r=JSON.parse(line);
  if(r.type!=='part'||!known.has(publicPath(r.filename))||!(r.size>0))continue;
  if(typeof r.source_path!=='string'||!r.source_path.includes('/node_modules/next/dist/compiled/'))continue;
  const name=r.source_path.split('/node_modules/next/dist/compiled/')[1]?.split('/')[0];
  if(!allowed.has(name))continue;
  const file=vendorPath(r.source_path);
  if(!file){unresolved.add(name);continue;}
  const key=file.name+'/'+file.path;
  const entry=files.get(key)??{...file,outputs:new Set()};
  entry.outputs.add(publicPath(r.filename));
  files.set(key,entry);
 }
 return {files:[...files.values()].map(f=>({...f,outputs:[...f.outputs].sort()})),unresolved:[...unresolved].sort()};
}
function boundedRead(base,parts){
 let file=resolve(base);
 for(const part of parts){
  assert.match(part,/^[A-Za-z0-9_.-]+$/);
  assert.ok(part!=='.'&&part!=='..');
  file=resolve(file,part);
  assert.ok(!lstatSync(file).isSymbolicLink());
 }
 assert.ok(!relative(base,file).split(sep).includes('..'));
 const stat=lstatSync(file);assert.ok(stat.isFile()&&stat.size<=4*1024*1024);
 return readFileSync(file);
}
async function boundedFetch(url,limit){
 const response=await fetch(url,{redirect:'error',signal:AbortSignal.timeout(30000)});
 assert.ok(response.ok&&response.body);
 const chunks=[];let size=0;
 for await(const chunk of response.body){size+=chunk.length;assert.ok(size<=limit);chunks.push(Buffer.from(chunk));}
 return Buffer.concat(chunks);
}
async function npmArtifact(name,version,destination){
 assert.ok(allowed.has(name));assert.match(version,/^[0-9A-Za-z.-]+$/);
 const meta=JSON.parse(await boundedFetch('https://registry.npmjs.org/'+name+'/'+version,2*1024*1024));
 assert.equal(meta.name,name);assert.equal(meta.version,version);
 const url='https://registry.npmjs.org/'+name+'/-/'+name+'-'+version+'.tgz';
 assert.equal(meta.dist.tarball,url);
 assert.match(meta.dist.integrity,/^sha512-[A-Za-z0-9+/]{86}==$/);
 const archive=await boundedFetch(url,16*1024*1024);
 assert.equal('sha512-'+createHash('sha512').update(archive).digest('base64'),meta.dist.integrity);
 const path=join(destination,name+'.tgz');writeFileSync(path,archive);
 const read=member=>execFileSync('tar',['-xOzf',path,'package/'+member],{maxBuffer:4*1024*1024,timeout:10000,stdio:['ignore','pipe','ignore']});
 const manifest=JSON.parse(read('package.json'));
 assert.equal(manifest.name,name);assert.equal(manifest.version,version);
 return {read,archiveSha256:sha(archive),integrity:meta.dist.integrity};
}
export function aliasReactRequires(text){
 return text.replace(/require\(["']react["']\)/g,'require("next/dist/compiled/react")')
 .replace(/require\(["']react-dom["']\)/g,'require("next/dist/compiled/react-dom")')
 .replace(/require\(["']scheduler["']\)/g,'require("next/dist/compiled/scheduler")');
}
async function main(graphPath,installedPath,upstreamPath){
 assert.equal(execFileSync('git',['-C',upstreamPath,'rev-parse','HEAD'],{encoding:'utf8',timeout:10000}).trim(),expectedRevision);
 const candidates=JSON.parse(readFileSync(root+'/portal-vendor-source-candidates.json'));
 assert.equal(candidates.sourceRevision,expectedRevision);
 const upstreamManifest=JSON.parse(boundedRead(upstreamPath,['package.json']));
 const nextManifest=JSON.parse(boundedRead(upstreamPath,['packages','next','package.json']));
 const recipe=boundedRead(upstreamPath,['packages','next','taskfile.js']).toString('utf8');
 assert.equal(nextManifest.version,'16.5.1');
 assert.ok(recipe.includes("require.resolve('process/browser')"));
 assert.ok(recipe.includes('const channel = opts.experimental ? '+String.fromCharCode(96)+'experimental-builtin'+String.fromCharCode(96)+' : '+String.fromCharCode(96)+'builtin'+String.fromCharCode(96)));
 const declared={...upstreamManifest.dependencies,...upstreamManifest.devDependencies};
 for(const c of candidates.observations){
  if(c.name==='process')assert.equal(nextManifest.devDependencies.process,c.version);
  else assert.equal(declared[aliases[c.name]],'npm:'+c.name+'@'+c.version);
 }
 assert.ok(lstatSync(graphPath).size<=32*1024*1024);
 const graph=readFileSync(graphPath);
 const publicReport=JSON.parse(readFileSync(root+'/portal-verification.json'));
 const observed=observedFiles(graph.toString('utf8'),publicReport.results.filter(r=>r.outcome==='uid-matched'));
 const temp=mkdtempSync(join(tmpdir(),'vendor-sbom-'));
 try{
  const packages=[];
  for(const c of candidates.observations){
   const artifact=await npmArtifact(c.name,c.version,temp);
   const files=[];
   for(const f of observed.files.filter(f=>f.name===c.name)){
    const suffix=[c.name,...f.path.split('/')];
    let installed,upstream;
    try{
     installed=boundedRead(installedPath,suffix);
     upstream=boundedRead(upstreamPath,['packages','next','src','compiled',...suffix]);
    }catch{
     files.push({...f,status:'file-unavailable'});continue;
    }
    let npmMatch='transformed-or-unavailable';
    try{
     const original=artifact.read(f.path);
     if(installed.equals(original))npmMatch='exact-original';
     else if(['react','react-dom'].includes(c.name)&&installed.equals(Buffer.from(aliasReactRequires(original.toString('utf8')))))npmMatch='exact-documented-require-rewrite';
    }catch{}
    files.push({...f,installedSha256:sha(installed),upstreamSha256:sha(upstream),status:installed.equals(upstream)?'exact-upstream-release-file':'different',npmMatch});
   }
   const complete=files.length>0&&!observed.unresolved.includes(c.name)&&files.every(f=>f.status==='exact-upstream-release-file');
   packages.push({name:c.name,versionCandidate:c.version,archiveSha256:artifact.archiveSha256,registryIntegrity:artifact.integrity,files,
     status:complete?'upstream-release-source-corroborated':'unresolved',
     originalNpmByteMatch:files.length>0&&files.every(f=>['exact-original','exact-documented-require-rewrite'].includes(f.npmMatch))});
  }
  console.log(JSON.stringify({sourceRevision:expectedRevision,graphSha256:sha(graph),packages,scope:'Observed public graph source files compared byte-for-byte with the exact upstream release tree. Original npm packages fetched and integrity-checked separately; transformed bytes are not assumed equivalent. Source corroboration is not build attestation or exhaustive component coverage.'},null,2));
  if(packages.some(p=>p.status!=='upstream-release-source-corroborated'))process.exitCode=1;
 }finally{rmSync(temp,{recursive:true,force:true});}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href)await main(resolve(process.argv[2]),resolve(process.argv[3]),resolve(process.argv[4]));
