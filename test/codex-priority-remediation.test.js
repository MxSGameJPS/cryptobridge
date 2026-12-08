import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { scan } from '../packages/scanner/index.js';
import { inventory } from '../packages/inventory/index.js';
import { migrationWorklist } from '../packages/migration/evidence.js';
import { toCbom } from '../packages/reports/cbom.js';

test('CX-002 Web Crypto separates wrapping, unwrapping and imported key algorithms', () => {
  const source = [
    "import { webcrypto } from 'node:crypto';",
    "crypto.subtle.wrapKey('raw',k,w,'AES-KW');",
    "await webcrypto.subtle.unwrapKey('raw',d,k,'AES-KW',{name:'AES-GCM'},false,['encrypt']);",
    "crypto.subtle.wrapKey('raw',k,w,{name:'RSA-OAEP'});",
    "crypto.subtle.unwrapKey('raw',d,k,unknown,{name:'AES-GCM'},false,['encrypt']);",
    "crypto.subtle.wrapKey('raw',k,w,'SHA-256');",
    "crypto.subtle.unwrapKey(...args);",
    "function shadow(crypto){ return crypto.subtle.wrapKey('raw',k,w,'AES-KW'); }"
  ].join('\n');
  const result=analyzeSource('wrap.mjs',source);
  assert.equal(result.status,'parsed');
  assert.deepEqual(result.operations.map(x=>[x.algorithm,x.purpose]),[
    ['AES-KW','key-wrap'],['AES-KW','key-unwrap'],['AES-GCM','key-import'],
    ['RSA','key-wrap'],[null,'key-unwrap'],['AES-GCM','key-import'],
    [null,'key-wrap'],[null,'key-unwrap'],[null,'key-import']
  ]);
  const bom=toCbom({schemaVersion:'1.1',operations:result.operations});
  assert.ok(bom.components.some(x=>x.name==='AES-KW'&&x.properties.some(p=>p.value==='key-wrap')));
  assert.ok(bom.components.some(x=>x.name==='AES-GCM'&&x.properties.some(p=>p.value==='key-import')));
});

test('CX-003 preserves declared dependencies without claiming a lockfile resolution', async () => {
  const root=await mkdtemp(join(tmpdir(),'cb-codex-'));
  try {
    await writeFile(join(root,'package.json'),JSON.stringify({name:'fixture',version:'1.0.0',
      dependencies:{jose:'^6.0.0'},peerDependencies:{'node-forge':'^1.3.1'}}));
    await writeFile(join(root,'a.mjs'),"import { CompactSign } from 'jose'; new CompactSign(data).setProtectedHeader({alg:'ES256'}).sign(key);");
    const result=await scan(root), dependencies=await inventory(root);
    const plan=migrationWorklist({...result,inventory:dependencies});
    assert.equal(plan.dependencies.length,2);
    const jose=plan.dependencies.find(x=>x.name==='jose'), peer=plan.dependencies.find(x=>x.name==='node-forge');
    assert.deepEqual([jose.source,jose.section,jose.range,jose.usageDetected],['manifest','dependencies','^6.0.0',true]);
    assert.deepEqual([peer.source,peer.section,peer.range,peer.usageDetected],['manifest','peerDependencies','^1.3.1',false]);
    assert.ok(plan.dependencies.every(x=>!Object.hasOwn(x,'version')));
    const both=migrationWorklist({...result,inventory:{...dependencies,resolved:[{name:'jose',version:'6.0.0',location:'node_modules/jose'}]}});
    assert.equal(both.dependencies.length,3);
    assert.equal(both.dependencies[0].source,'lockfile-resolution');
    assert.equal(both.dependencies[0].version,'6.0.0');
    assert.ok(both.dependencies[0].usageDetected);
  } finally { await rm(root,{recursive:true,force:true}); }
});
