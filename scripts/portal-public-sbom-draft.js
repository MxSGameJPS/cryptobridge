import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

const prefix='src/.vercel/output/static/';
const hashPattern=/^[a-f0-9]{64}$/;
const prop=(name,value)=>({name:'cryptobridge:'+name,value:String(value)});
export function buildDraft(report,comparison,attribution){
  assert.equal(report.matched,61);
  assert.equal(comparison.exact,61);
  assert.deepEqual(comparison.extra,[]);
  assert.equal(attribution.expected,9);
  assert.equal(attribution.matchedOutputs,9);
  assert.equal(attribution.outputs.length,9);
  const records=report.results.filter(r=>r.outcome==='uid-matched');
  assert.equal(records.length,61);
  const files=records.map(r=>{
    assert.ok(r.path.startsWith(prefix));
    assert.match(r.sha256,hashPattern);
    assert.ok(Number.isSafeInteger(r.bytes)&&r.bytes>=0);
    const name=r.path.slice(prefix.length);
    assert.ok(name.split('/').every(x=>x&&x!=='.'&&x!=='..'));
    const matches=comparison.results.filter(c=>c.path===name);
    assert.equal(matches.length,1);
    assert.equal(matches[0].outcome,'exact');
    assert.equal(matches[0].actualSha256,r.sha256);
    return {type:'file','bom-ref':'file:'+name,name,hashes:[{alg:'SHA-256',content:r.sha256}],properties:[prop('bytes',r.bytes)]};
  });
  assert.equal(new Set(files.map(f=>f.name)).size,61);
  const libraries=new Map();
  const linked=new Set();
  for(const row of attribution.outputs){
    assert.ok(row.path.startsWith(prefix+'_next/static/chunks/'));
    const file=files.find(f=>f.name===row.path.slice(prefix.length));
    assert.ok(file&&!linked.has(file.name));
    linked.add(file.name);
    assert.equal(file.hashes[0].content,row.sha256);
    assert.ok(row.outputRecords>0);
    file.properties.push(prop('analyzer-coverage',row.coverage.join(',')),prop('unresolved-or-project-parts',row.parts.filter(p=>p.kind==='unresolved-or-project').reduce((n,p)=>n+p.records,0)));
    for(const item of row.parts){
      if(item.kind==='unresolved-or-project')continue;
      assert.ok(['installed-package','vendored'].includes(item.kind));
      assert.match(item.name,/^(?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+$/i);
      const id=[item.kind,item.parent??'',item.parentVersion??'',item.name,item.version??''].join(':');
      const prior=libraries.get(id)??{type:'library','bom-ref':'observed:'+id,name:item.name,
        ...(item.version?{version:item.version}:{}),properties:[prop('identity-kind',item.kind),prop('version-status',item.version?'observed-metadata':'unknown'),...(item.parent?[prop('vendor-parent',item.parent+'@'+item.parentVersion)]:[])]};
      prior.properties.push(prop('observed-output',file.name));
      libraries.set(id,prior);
    }
  }
  assert.equal(linked.size,9);
  const bomRef='portal:public-deployment-2026-12-15';
  return {bomFormat:'CycloneDX',specVersion:'1.6',version:1,
    metadata:{component:{type:'application','bom-ref':bomRef,name:'CryptoBridge public portal',version:'deployment-2026-12-15'},properties:[
      prop('status','research-draft-not-adopted'),prop('deployment',report.deployment),
      prop('graph-sha256',attribution.graphSha256),prop('scope','61 verified public files and observed positive-sized graph part identities; unresolved identities and coverage gaps remain'),
      prop('coverage','incomplete'),prop('limitations','Not an exhaustive distributed component inventory; no assertion of unknown versions or dependencies')]},
    components:[...files,...[...libraries.values()].sort((a,b)=>a['bom-ref'].localeCompare(b['bom-ref']))],
    compositions:[{aggregate:'incomplete',assemblies:[bomRef]}]};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
 const read=p=>JSON.parse(readFileSync(p,'utf8'));
 const result=buildDraft(read('reviews/osps-public-0.1.0/portal-verification.json'),read(process.argv[2]),read(process.argv[3]));
 writeFileSync(process.argv[4],JSON.stringify(result,null,2)+'\n');
 console.log(JSON.stringify({files:result.components.filter(c=>c.type==='file').length,libraries:result.components.filter(c=>c.type==='library').length,unknownVersions:result.components.filter(c=>c.type==='library'&&!c.version).length,composition:result.compositions[0].aggregate}));
}
