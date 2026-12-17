import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,statSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const maxBytes=32*1024*1024;
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
export function summarizeGraph(text,components){
  const installed=new Map();
  for(const item of components){
    const list=installed.get(item.name)??new Set();
    list.add(item.version);
    installed.set(item.name,list);
  }
  const known=new Map(),unknown=new Set(),vendors=new Set(),shapes=new Map();
  let lines=0,nodes=0,pathReferences=0;
  for(const line of text.split(/\r?\n/)){
    if(!line.trim())continue;
    assert.ok(++lines<=200000,'Graph record limit');
    const record=JSON.parse(line);
    assert.ok(record!==null&&typeof record==='object'&&!Array.isArray(record));
    const type=typeof record.type==='string'&&/^[a-zA-Z0-9_-]{1,64}$/.test(record.type)?record.type:'untyped';
    shapes.set(type,(shapes.get(type)??0)+1);
    const pending=[record];
    while(pending.length){
      assert.ok(++nodes<=2000000,'Graph node limit');
      const value=pending.pop();
      if(typeof value==='string'){
        let path=value.replaceAll('\\','/');
        try{path=decodeURIComponent(path)}catch{continue;}
        if(path.length>4096)continue;
        const m=[...path.matchAll(/(?:^|\/)node_modules\/((?:@[A-Za-z0-9_.-]+\/)?[A-Za-z0-9_.-]+)(?=\/|$)/g)];
        if(!m.length)continue;
        pathReferences++;
        const name=m.at(-1)[1];
        const versions=installed.get(name);
        if(versions?.size===1)known.set(name,[...versions][0]);
        else unknown.add(name);
        if(name==='next'){
          const vendor=path.match(/\/dist\/compiled\/((?:@[A-Za-z0-9_.-]+\/)?[A-Za-z0-9_.-]+)(?=\/|$)/);
          if(vendor)vendors.add(vendor[1]);
        }
      }else if(value!==null&&typeof value==='object'){
        for(const child of Object.values(value))pending.push(child);
      }
    }
  }
  assert.ok(lines>0);
  assert.ok(pathReferences>0,'No recognizable module path references; inspect export format');
  return {lines,pathReferences,recordTypes:Object.fromEntries([...shapes].sort()),installedReferences:[...known].sort().map(([name,version])=>({name,version})),unresolvedReferences:[...unknown].sort(),vendoredNamesVersionUnresolved:[...vendors].sort(),
    scope:'Unclassified graph references across exported record types. Not proof of client inclusion, exact chunk attribution, full vendored versions or complete distributed SBOM.'};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  const file=resolve(process.argv[2]);
  assert.ok(statSync(file).size<=maxBytes,'Graph byte limit');
  const bytes=readFileSync(file);
  assert.ok(bytes.length<=maxBytes);
  const inputs=JSON.parse(readFileSync('reviews/osps-public-0.1.0/portal-inputs/installed-build-input.sbom.json','utf8'));
  console.log(JSON.stringify({graphSha256:digest(bytes),...summarizeGraph(bytes.toString('utf8'),inputs.components)},null,2));
}
