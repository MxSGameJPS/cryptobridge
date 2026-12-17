import assert from 'node:assert/strict';
import { readFileSync, lstatSync } from 'node:fs';
import { resolve, relative, sep } from 'node:path';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
const names=/^(?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+$/i;
export function schemaSummary(text){
  const byType=new Map();
  let count=0;
  for(const line of text.split(/\r?\n/)){
    if(!line.trim())continue;
    assert.ok(++count<=200000);
    const record=JSON.parse(line);
    assert.ok(record&&typeof record==='object'&&!Array.isArray(record));
    const type=record.type;
    assert.match(type,/^[a-zA-Z0-9_-]{1,64}$/);
    const entry=byType.get(type)??{count:0,fields:new Map()};
    entry.count++;
    for(const [key,value] of Object.entries(record)){
      assert.match(key,/^[a-zA-Z0-9_-]{1,80}$/);
      const kind=value===null?'null':Array.isArray(value)?'array':typeof value;
      const field=entry.fields.get(key)??new Set();
      field.add(kind);
      entry.fields.set(key,field);
    }
    byType.set(type,entry);
  }
  assert.ok(count>0);
  return Object.fromEntries([...byType].sort().map(([type,e])=>[type,{count:e.count,fields:Object.fromEntries([...e.fields].sort().map(([k,v])=>[k,[...v].sort()]))}]));
}
export function vendorManifest(root,name){
  assert.match(name,names);
  assert.ok(name.split('/').every(x=>x!=='.'&&x!=='..'));
  const path=resolve(root,...name.split('/'),'package.json');
  assert.ok(relative(root,path).split(sep)[0]!=='..');
  try{
    let directory=root;
    for(const segment of [...name.split('/'),'package.json']){
      directory=resolve(directory,segment);
      assert.ok(!lstatSync(directory).isSymbolicLink());
    }
    const stat=lstatSync(path);
    assert.ok(stat.isFile()&&stat.size<=65536);
    const bytes=readFileSync(path);
    const data=JSON.parse(bytes);
    const version=typeof data.version==='string'&&/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/.test(data.version)?data.version:null;
    return {name,manifestName:typeof data.name==='string'&&names.test(data.name)?data.name:null,version,manifestSha256:createHash('sha256').update(bytes).digest('hex'),status:version?'manifest-version-observed':'unresolved'};
  }catch{return {name,status:'unresolved'};}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  const graph=resolve(process.argv[2]);
  assert.ok(lstatSync(graph).size<=32*1024*1024);
  const known=JSON.parse(readFileSync('reviews/osps-public-0.1.0/portal-module-graph-summary.json','utf8'));
  const result={schema:schemaSummary(readFileSync(graph,'utf8')),vendors:known.vendoredNamesVersionUnresolved.map(name=>vendorManifest(resolve(process.argv[3]),name)),scope:'Graph schema and installed vendor metadata only; not shipped-component attribution.'};
  console.log(JSON.stringify(result,null,2));
}
