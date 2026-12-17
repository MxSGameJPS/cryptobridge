import assert from 'node:assert/strict';
import {readFileSync,lstatSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {attributeSource} from './attribute-portal-bundles.js';
const prefix='src/.vercel/output/static/';
export function publicPath(name){
  if(typeof name!=='string'||name.length>1024||name.includes('\\')||name.includes('?')||name.includes('#'))return null;
  const value=name.replace(/^\[client-fs\]\/_next\//,'_next/').replace(/^\/_next\//,'_next/').replace(/^\/?static\/chunks\//,'_next/static/chunks/').replace(/^\.next\/static\/chunks\//,'_next/static/chunks/');
  if(!/^_next\/static\/chunks\/[A-Za-z0-9_.-]+\.(?:js|css)$/.test(value)||value.split('/').some(x=>x==='..'||x==='.'))return null;
  return prefix+value;
}
export function correlate(text,records,installed,vendors){
  const expected=records.filter(row=>row.outcome==='uid-matched'&&row.path.startsWith(prefix+'_next/static/chunks/')&&/\.(?:js|css)$/.test(row.path));
  const assets=new Map(expected.map(row=>[row.path,{path:row.path,sha256:row.sha256,bytes:row.bytes,outputRecords:0,coverage:[],parts:new Map()}]));
  const coverage=new Set(),ignoredOutputs=new Set(),unmappedStaticPaths=new Set();
  let lines=0,partRows=0;
  for(const line of text.split(/\r?\n/)){
    if(!line.trim())continue;
    assert.ok(++lines<=200000);
    const row=JSON.parse(line);
    if(row.type!=='output'&&row.type!=='part')continue;
    const asset=assets.get(publicPath(row.filename));
    if(!asset){
      if(row.type==='output'&&typeof row.filename==='string'){
        const name=row.filename;
        if(name.includes('static/chunks/')&&/^[A-Za-z0-9_./\[\]-]{1,256}$/.test(name)&&!name.startsWith('/')&&!name.split('/').some(x=>x==='..'))unmappedStaticPaths.add(name);
        ignoredOutputs.add(name.startsWith('server/')||name.startsWith('.next/server/')?'server-path':name.includes('static/chunks/')?'different-static-path':'other-path');
      }
      continue;
    }
    if(row.type==='output'){
      asset.outputRecords++;
      assert.equal(typeof row.coverage,'string');
      assert.match(row.coverage,/^[a-zA-Z0-9_-]{1,80}$/);
      asset.coverage.push(row.coverage);coverage.add(row.coverage);
    }else{
      assert.ok(Number.isSafeInteger(row.size)&&row.size>=0);
      assert.ok(typeof row.source_path==='string'&&row.source_path.length<=4096);
      partRows++;
      if(row.size===0)continue;
      const source=row.source_path;
      const item=attributeSource(source,installed);
      let entry;
      if(item.kind==='vendored-version-unresolved'){
        const vendor=vendors.find(v=>v.name===item.vendor);
        entry={kind:'vendored',name:item.vendor??'unknown',version:vendor?.version??null,parent:'next',parentVersion:item.version};
      }else if(item.kind==='installed-package')entry={kind:item.kind,name:item.name,version:item.version};
      else entry={kind:'unresolved-or-project',name:item.name??null,version:null};
      const key=JSON.stringify(entry);
      const prior=asset.parts.get(key)??{...entry,records:0};
      prior.records++;
      asset.parts.set(key,prior);
    }
  }
  const outputs=[...assets.values()].map(row=>({...row,coverage:[...new Set(row.coverage)].sort(),parts:[...row.parts.values()]}));
  return {expected:expected.length,matchedOutputs:outputs.filter(a=>a.outputRecords>0).length,withNonzeroParts:outputs.filter(a=>a.parts.length>0).length,partRows,coverageLabels:[...coverage].sort(),ignoredOutputCategories:[...ignoredOutputs].sort(),unmappedStaticPaths:[...unmappedStaticPaths].sort(),outputs,scope:'Analyzer output and nonzero part references joined to exact reproduced public filenames. Analyzer coverage labels preserved without interpreting them as completeness. No attribution by basename; unknown versions and unmapped assets stay unresolved.'};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 const graph=resolve(process.argv[2]);assert.ok(lstatSync(graph).size<=32*1024*1024);
 const bytes=readFileSync(graph);
 const report=JSON.parse(readFileSync('reviews/osps-public-0.1.0/portal-verification.json','utf8'));
 const inputs=JSON.parse(readFileSync('reviews/osps-public-0.1.0/portal-inputs/installed-build-input.sbom.json','utf8'));
 const vendor=JSON.parse(readFileSync('reviews/osps-public-0.1.0/portal-vendor-manifests.json','utf8'));
 const output=correlate(bytes.toString('utf8'),report.results,inputs.components,vendor.vendors);
 console.log(JSON.stringify({graphSha256:createHash('sha256').update(bytes).digest('hex'),...output},null,2));
 if(output.matchedOutputs!==output.expected||output.withNonzeroParts!==output.expected)process.exitCode=1;
}
