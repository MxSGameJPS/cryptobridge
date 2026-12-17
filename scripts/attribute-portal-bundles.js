import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,readdirSync,lstatSync} from 'node:fs';
import {resolve,relative,sep,dirname,basename} from 'node:path';
import {pathToFileURL} from 'node:url';

const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const prefix='src/.vercel/output/static/';
export function sourcePaths(map,depth=0){
  assert.ok(depth<=8,'Nested map limit');
  assert.equal(map.version,3);
  if(Array.isArray(map.sections)){
    assert.ok(map.sections.length<=10000);
    return map.sections.flatMap(section=>{
      assert.ok(section.map && !section.url,'External map section unsupported');
      return sourcePaths(section.map,depth+1);
    });
  }
  assert.ok(Array.isArray(map.sources)&&map.sources.length<=100000);
  assert.ok(map.sources.every(value=>typeof value==='string'&&value.length<=4096));
  return map.sources.map(value=>map.sourceRoot?String(map.sourceRoot)+'/'+value:value);
}
export function matchingPublicAsset(bytes,records){
  const raw=sha(bytes);
  const exact=records.filter(row=>row.sha256===raw&&row.bytes===bytes.length);
  if(exact.length)return {paths:exact.map(row=>row.path),mode:'exact'};
  const text=bytes.toString('utf8');
  assert.ok(Buffer.from(text).equals(bytes),'Non UTF-8 chunk');
  const match=/(?:\r?\n)?\/\/[#@] sourceMappingURL=[^\r\n]+\r?\n?$/.exec(text);
  if(!match)return {paths:[],mode:'unmatched'};
  const variants=[text.slice(0,match.index),text.slice(0,match.index)+(match[0].startsWith('\r\n')?'\r\n':match[0].startsWith('\n')?'\n':'')];
  const matches=records.filter(row=>variants.some(v=>Buffer.byteLength(v)===row.bytes&&sha(v)===row.sha256));
  return {paths:matches.map(row=>row.path),mode:matches.length?'source-map-comment-only':'unmatched'};
}
export function attributeSource(source,installed){
  let text=source.replaceAll('\\','/');
  try{text=decodeURIComponent(text)}catch{return {kind:'unresolved',source};}
  const matches=[...text.matchAll(/(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)/g)];
  if(!matches.length)return {kind:'unresolved-or-project',source};
  const name=matches.at(-1)[1];
  const versions=installed.filter(c=>c.name===name);
  if(versions.length!==1)return {kind:'unresolved',source,name};
  const version=versions[0].version;
  if(name==='next'&&/\/dist\/compiled\//.test(text)){
    const vendored=text.split('/dist/compiled/')[1]?.split('/');
    const vendor=vendored?.[0]?.startsWith('@')?vendored.slice(0,2).join('/'):vendored?.[0];
    return {kind:'vendored-version-unresolved',source,name,version,vendor};
  }
  return {kind:'installed-package',source,name,version};
}
function main(output){
  const report=JSON.parse(readFileSync('reviews/osps-public-0.1.0/portal-verification.json','utf8'));
  const input=JSON.parse(readFileSync('reviews/osps-public-0.1.0/portal-inputs/installed-build-input.sbom.json','utf8'));
  const records=report.results.filter(row=>row.outcome==='uid-matched'&&row.path.startsWith(prefix+'_next/static/chunks/')&&row.path.endsWith('.js'));
  assert.ok(records.length>0);
  const chunks=[];
  function walk(dir){
    for(const entry of readdirSync(dir,{withFileTypes:true})){
      const path=resolve(dir,entry.name);
      assert.ok(!entry.isSymbolicLink());
      if(entry.isDirectory())walk(path);
      else if(entry.isFile()&&path.endsWith('.js')){
        assert.ok(lstatSync(path).size<=8*1024*1024);
        const bytes=readFileSync(path);
        const match=matchingPublicAsset(bytes,records);
        if(!match.paths.length)continue;
        let mapBytes;
        try{const mp=path+'.map';const stat=lstatSync(mp);assert.ok(stat.isFile()&&!stat.isSymbolicLink()&&stat.size<=32*1024*1024);mapBytes=readFileSync(mp);}catch{
          chunks.push({paths:match.paths,mode:match.mode,mapStatus:'missing-or-unverified',sources:[]});continue;
        }
        const sources=[...new Set(sourcePaths(JSON.parse(mapBytes)))].sort().map(s=>attributeSource(s,input.components));
        chunks.push({paths:match.paths,mode:match.mode,mapStatus:'parsed',mapSha256:sha(mapBytes),sources});
      }
    }
  }
  walk(resolve(output,'_next/static/chunks'));
  const matched=new Set(chunks.flatMap(c=>c.paths));
  const mapped=new Set(chunks.filter(c=>c.mapStatus==='parsed').flatMap(c=>c.paths));
  const packageNames=[...new Set(chunks.flatMap(c=>c.sources.filter(s=>s.kind==='installed-package').map(s=>s.name+'@'+s.version)))].sort();
  const result={expected:records.length,matched:matched.size,mapped:mapped.size,packageNames,chunks,unmatched:records.filter(r=>!matched.has(r.path)).map(r=>r.path),
    scope:'Experimental source-map attribution; matches exact original bytes or removes only a terminal source map comment. Maps are not deployed. Vendored versions and generated/project paths require separate review; no completeness claim.'};
  console.log(JSON.stringify(result,null,2));
  if(mapped.size!==records.length)process.exitCode=1;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href)main(process.argv[2]);
