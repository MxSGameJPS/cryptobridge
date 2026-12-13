// Controles diferenciais com fontes sintéticas. Nenhuma das fontes é avaliada como programa.
import {mkdtempSync, writeFileSync, mkdirSync, rmSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
const api=await import(pathToFileURL(resolve('index.js')));
const {summarizeReportComparison}=await import(pathToFileURL(resolve('packages/agents/comparison.js')));
const dir=mkdtempSync(join(tmpdir(),'cb-control-'));
const out={node:process.version,scope:{},precision:{},cbom:{}};
function cli(...args){
  const v=spawnSync(process.execPath,['packages/cli/index.js',...args],{encoding:'utf8',timeout:60000});
  if(![0,1,2].includes(v.status)) throw Error(v.stderr || String(v.error));
  return {exit:v.status,value:JSON.parse(v.stdout)};
}
function project(label,src,folder){
  const root=join(dir,label);
  mkdirSync(root);
  writeFileSync(join(root,'package.json'),'{"name":"controle","version":"0.1.0","type":"module"}');
  writeFileSync(join(root,'main.mjs'),src);
  if(folder){
    mkdirSync(join(root,folder),{recursive:true});
    writeFileSync(join(root,folder,'sample.js'),'export const a=0;\n');
  }
  return root;
}
function checks(root){
  return ['strict','investigative'].map(mode=>{
    const r=cli('check',root,'--policy','policies/example.json','--'+mode);
    return {exit:r.exit,...r.value.check,skips:r.value.semanticSkipped};
  });
}
try{
  let base;
  for(const [name,folder] of Object.entries({base:null,root:'node_modules/lib',nested:'src/node_modules/lib',generated:'dist'})){
    const p=project(name,'export const value=1;\n',folder);
    const scan=cli('scan',p);
    const f=join(dir,name+'.json');
    writeFileSync(f,JSON.stringify(scan.value));
    const diff=cli('diff',join(dir,'base.json'),f);
    const cbom=api.toCbom(scan.value);
    base??=scan.value;
    const comparison=summarizeReportComparison(base,scan.value);
    const plan=cli('plan',p).value;
    out.scope[name]={scan:scan.exit,exclusions:scan.value.scopeExclusions,check:checks(p),diff,comparison,
      cbom:cbom.properties.filter(x=>/coverage|scope/.test(x.name)),migration:plan.worklist.review};
  }
  for(const [id,src] of Object.entries({ordinary:'export const title = document.title;',
      alias:'const view=window; export const title=view.document.title;',
      locale:"export const getLocale = lang => import('./locales/'+lang+'.js');",
      literal:"export const getLocale = () => import('./locales/en.js');",
      text:"export const label='MD5';",comment:"// MD5\nexport const label='';"})){
    const p=project(id,src);
    const r=cli('scan',p).value;
    out.precision[id]={src,check:checks(p),operations:r.operations,lexical:r.findings};
  }
  for(const name of ['aes128','aes256','rsa1024','rsa4096','sha1sig','sha1hash','k256','p256','mldsa44','mldsa87','oaep','pkcs1']){
    const s=cli('scan','reviews/claude-opus-fase1-r3-evidence/fixtures/cb/'+name).value;
    out.cbom[name]={ops:s.operations,components:api.toCbom(s).components};
  }
  const report=cli('plan','reviews/claude-opus-fase1-r3-evidence/fixtures/mig').value;
  const {worklist,snapshot}=api.prepareMigrationReview(report);
  const supplied=['test-evidence','rollback-plan','compatibility-review','key-lifecycle-review'].map((kind,i)=>({kind,id:'item-'+i,bytes:Buffer.from(kind)}));
  const artifacts=supplied.map(({kind,id,bytes})=>({kind,id,sha256:createHash('sha256').update(bytes).digest('hex')}));
  const meta={reviewerId:'avaliador',reviewedAt:'2026-12-13T00:00:00.000Z',decision:'recommend-review',artifacts};
  const rec=x=>api.recordMigrationDecision(report,worklist,snapshot,x);
  const status=v=>api.assessMigrationDecision(report,worklist,snapshot,v);
  const r=rec(meta);
  const verify=(bytes,record=r)=>api.verifyMigrationArtifacts(report,worklist,snapshot,record,bytes);
  const empty=rec({...meta,decision:'defer',artifacts:[]});
  const placeholder=rec({...meta,artifacts:artifacts.map(x=>({...x,sha256:'0'.repeat(64)}))});
  out.migration={state:worklist.review,initial:status(r),alternate:status(rec({...meta,reviewerId:'avaliador2'})),
     updatedMetadata:status({...r,reviewerId:'avaliador2'}),reordered:verify(supplied.toReversed()),
     changed:verify([{...supplied[0],bytes:Buffer.from('diferente')},...supplied.slice(1)]),
     missing:verify(supplied.slice(1)),repeated:verify([supplied[1],...supplied.slice(1)]),
     empty:status(empty),emptyVerification:verify([],empty),placeholder:status(placeholder),
     placeholderVerification:verify(supplied,placeholder),extraField:status({...r,artifactsVerified:true}),
     invalidFlag:status({...r,executionAuthorized:true})};
  console.log(JSON.stringify(out,null,2));
  assert.equal(out.migration.reordered.verified,4);
  assert.equal(out.migration.changed.status,'mismatch');
  assert.equal(out.migration.missing.status,'unverified');
  assert.ok(out.scope.nested.check.every(x=>x.exit===2));
  assert.ok(out.scope.root.check.every(x=>x.exit===0));
}finally{rmSync(dir,{recursive:true,force:true});}

