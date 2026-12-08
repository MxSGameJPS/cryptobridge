import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';

const root=resolve(process.argv[2]);
if (process.argv[3]) {
  const {scan}=await import(pathToFileURL(join(root,'packages/scanner/index.js')));
  const start=performance.now();
  const res=await scan(process.argv[3]);
  console.log(JSON.stringify({scanMs:performance.now()-start, peakKiB:process.resourceUsage().maxRSS,
    arquivos:res.coverage.filesParsed, bytes:res.coverage.sourceBytes, operacoes:res.operations.length,
    pulados:res.semanticSkipped.length+res.skipped.length, truncado:res.coverage.truncated,
    resolver:res.coverage.resolver}));
} else {
  const base=await mkdtemp(join(tmpdir(),'cb-escala-'));
  const sizes=[8,80,800];
  const observations=[];
  try {
    for (const n of sizes) {
      const dir=join(base,String(n));
      await mkdir(dir);
      await writeFile(join(dir,'config.mjs'),"export const alg='sha256';");
      for (let i=0;i<n;i++) await writeFile(join(dir,'module-'+i+'.mjs'),
        "import {createHash} from 'node:crypto'; import {alg} from './config.mjs'; export const h=()=>createHash(alg);");
    }
    for (let round=0;round<5;round++) {
      for (let i=0;i<sizes.length;i++) {
        const n=sizes[(i+round)%sizes.length];
        const start=performance.now();
        const p=spawnSync(process.execPath,[fileURLToPath(import.meta.url),root,join(base,String(n))],
          {encoding:'utf8',timeout:90000});
        if (p.status!==0) throw new Error(p.error?.message??p.stderr);
        observations.push({n,rodada:round+1,totalMs:performance.now()-start,...JSON.parse(p.stdout)});
      }
    }
    const summary=sizes.map(n=>{
      const rows=observations.filter(row=>row.n===n);
      const values={};
      for (const field of ['totalMs','scanMs','peakKiB']) {
        const sorted=rows.map(r=>r[field]).sort((a,b)=>a-b);
        values[field]={min:sorted[0],mediana:sorted[2],p95:sorted[4],max:sorted[4]};
      }
      return {n,...values};
    });
    console.log(JSON.stringify({summary,observations},null,2));
  } finally {await rm(base,{recursive:true,force:true});}
}

