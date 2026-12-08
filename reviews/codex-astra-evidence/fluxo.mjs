import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
const root=resolve(process.argv[2]);
const cli=join(root,'packages/cli/index.js');
const {scan}=await import(pathToFileURL(join(root,'packages/scanner/index.js')));
const dir=await mkdtemp(join(tmpdir(),'cb-inventario-'));
function run(command,args=[]) {
  const p=spawnSync(process.execPath,[cli,command,dir,...args],{encoding:'utf8'});
  if (p.error || !p.stdout) throw new Error(p.error?.message??p.stderr);
  return {status:p.status,report:JSON.parse(p.stdout)};
}
try {
  await writeFile(join(dir,'package.json'),JSON.stringify({name:'exemplo',version:'1.0.0',
    dependencies:{jose:'^6.0.0'},peerDependencies:{'node-forge':'^1.3.1'}}));
  await writeFile(join(dir,'a.mjs'),"import {CompactSign} from 'jose'; export const sign=(data,k)=>new CompactSign(data).setProtectedHeader({alg:'ES256'}).sign(k);");
  const plan=run('plan');
  await writeFile(join(dir,'a.mjs'),"import {createHash as h} from 'node:crypto'; function digest(s){return h(s)} digest('sha384');");
  const check=run('check',['--policy',join(root,'policies/example.json')]);
  const self=await scan(root);
  const counts={};
  for (const op of self.operations) {
    const category=op.algorithm??'desconhecida';
    counts[category]=(counts[category]??0)+1;
  }
  console.log(JSON.stringify({manifesto:{codigo:plan.status,inventory:plan.report.inventory,
    worklist:plan.report.worklist},wrapper:{codigo:check.status,operacoes:check.report.operations,
    check:check.report.check},projeto:{coverage:self.coverage,findings:self.findings.length,
    operacoes:self.operations.length,porFamilia:counts,skipped:self.skipped,semanticSkipped:self.semanticSkipped}},
    null,2));
} finally { await rm(dir,{recursive:true,force:true}); }

