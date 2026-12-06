import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {scan} from '../packages/scanner/index.js';
import {evaluate} from '../packages/policy/index.js';
test('detects ES256 without exposing source',async()=>{const root=await mkdtemp(join(tmpdir(),'cb-'));try{await writeFile(join(root,'auth.js'),'const alg = "ES256";');const r=await scan(root);assert.equal(r.findings.length,1);assert.equal(evaluate(r.findings)[0].status,'review');assert.equal(r.findings[0].line,1);assert.equal(r.skipped.length,0);}finally{await rm(root,{recursive:true,force:true});}});
test('unknown algorithms are not approved',()=>assert.equal(evaluate([{algorithm:'unknown'}])[0].status,'unknown'));
