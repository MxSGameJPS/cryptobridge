import assert from 'node:assert/strict';
import { readdirSync, writeFileSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { scan } from '../packages/scanner/scan.js';

export function partitionScopes(entries) {
  assert.equal(new Set(entries).size,entries.length);
  assert.ok(entries.includes('reviews'));
  const infrastructure=new Set(['.git','node_modules']);
  const rest=entries.filter(name=>name!=='reviews'&&!infrastructure.has(name)).sort();
  assert.ok(rest.length<=128);
  return [{name:'non-review',exclude:['reviews']},{name:'review',exclude:rest}];
}

export function validatePartition(report, name) {
  assert.equal(report.coverage.truncated,false, name+' truncated');
  assert.deepEqual(report.skipped,[]);
  assert.deepEqual(report.lexicalSkipped,[]);
  assert.ok(report.semanticSkipped.every(row=>['crypto-binding-escape','crypto-acquisition-unresolved'].includes(row.reason)),name+' unexpected semantic coverage loss');
  for(const row of [...report.findings,...report.operations]) {
    assert.equal(typeof row.file,'string');
    assert.equal(row.file.startsWith('reviews/'),name==='review','Unexpected partition evidence');
  }
}
function stable(value) {
  if(Array.isArray(value)) return value.map(stable);
  if(value!==null && typeof value==='object') return Object.fromEntries(Object.keys(value).sort().map(key=>[key,stable(value[key])]));
  return value;
}
function counts(rows) {
  const result=new Map();
  for(const row of rows){
    const key=JSON.stringify(stable(row));
    result.set(key,(result.get(key)??0)+1);
  }
  return result;
}
function subset(a,b) {
  const target=counts(b);
  return [...counts(a)].every(([key,count])=>(target.get(key)??0)>=count);
}
export function compareEvidence(full, partitions) {
  const union=key=>partitions.flatMap(report=>report[key]);
  const equal=(a,b)=>a.length===b.length&&subset(a,b);
  return {
    operationsEqual:equal(full.operations,union('operations')),
    semanticSkippedEqual:equal(full.semanticSkipped,union('semanticSkipped')),
    unsupportedFilesEqual:equal(full.unsupportedFiles,union('unsupportedFiles')),
    globalLexicalSubset:subset(full.findings,union('findings')),
    additionalLexicalOccurrences:union('findings').length-full.findings.length
  };
}

const summarize=report=>({coverage:report.coverage,findings:report.findings.length,operations:report.operations.length,
  skipped:report.skipped,lexicalSkipped:report.lexicalSkipped,semanticSkipped:report.semanticSkipped,
  scopeExclusions:report.scopeExclusions,unsupportedFiles:report.unsupportedFiles});
async function main(destination){
  const root=resolve('.');
  const full=await scan(root);
  const scopes=partitionScopes(readdirSync(root));
  const reports=[];
  for(const scope of scopes){
    const report=await scan(root,{exclude:scope.exclude});
    reports.push({name:scope.name,report});
    writeFileSync(join(destination,scope.name+'.json'),JSON.stringify(report));
  }
  writeFileSync(join(destination,'full.json'),JSON.stringify(full));
  const equivalence=compareEvidence(full,reports.map(x=>x.report));
  const summary={equivalence,full:summarize(full),partitions:reports.map(({name,report})=>({name,...summarize(report)})),
    scope:'Research only: full scan remains authoritative for global truncation and cross-scope resolution; partition results do not establish global completeness'};
  console.log(JSON.stringify(summary,null,2));
  for(const {name,report} of reports)validatePartition(report,name);
  assert.equal(reports.reduce((n,x)=>n+x.report.coverage.filesRead,0),full.coverage.filesRead,'File coverage count differs');
  assert.equal(reports.reduce((n,x)=>n+x.report.coverage.sourceBytes,0),full.coverage.sourceBytes,'Source byte coverage count differs');
  assert.ok(full.skipped.length===0);
  assert.ok(full.lexicalSkipped.every(row=>row.reason==='finding-limit'));
  for(const field of ['operationsEqual','semanticSkippedEqual','unsupportedFilesEqual','globalLexicalSubset']) assert.equal(equivalence[field],true,field);
  assert.ok(equivalence.additionalLexicalOccurrences>=0);
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href)await main(resolve(process.argv[2]));
