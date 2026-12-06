import test from 'node:test';
import assert from 'node:assert/strict';
import {plan} from '../packages/migration/index.js';
import {inventory} from '../packages/inventory/index.js';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
test('plans require approval and deduplicate',()=>{const p=plan([{algorithm:'P-256'},{algorithm:'P-256'}]);assert.equal(p.length,1);assert.equal(p[0].approvalRequired,true);});
test('inventory reports declared dependencies',async()=>{const root=await mkdtemp(join(tmpdir(),'cb-'));try{await writeFile(join(root,'package.json'),JSON.stringify({dependencies:{jose:'^6',react:'^19'}}));const r=await inventory(root);assert.equal(r.dependencies.length,1);assert.equal(r.dependencies[0].name,'jose');}finally{await rm(root,{recursive:true,force:true});}});
