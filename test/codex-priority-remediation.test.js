import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { scannerBuild } from '../packages/core/scanner-build.js';
import { compareReports } from '../packages/reports/diff.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';
import { mkdir } from 'node:fs/promises';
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


test('CX-004 closed single-call wrappers retain body evidence without redundant strict inconclusion', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cb-wrapper-'));
  const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
  const policy = fileURLToPath(new URL('../policies/example.json', import.meta.url));
  const prefix = "import {createHash as h} from 'node:crypto';\n";
  const run = async source => {
    await writeFile(join(root, 'a.mjs'), prefix + source);
    const child = spawnSync(process.execPath, [cli, 'check', root, '--policy', policy], {encoding:'utf8'});
    assert.equal(child.error, undefined);
    return { code: child.status, report: JSON.parse(child.stdout) };
  };
  try {
    for (const source of [
      "function digest(s){return h(s)}\ndigest('sha384');",
      "const digest = s => h(s);\ndigest('sha384');"
    ]) {
      const {code,report} = await run(source);
      assert.equal(code, 0, source);
      assert.equal(report.operations.length, 2);
      const body = report.operations.find(x => x.algorithm === null);
      assert.deepEqual(body.closedWrapperCaller, {file:'a.mjs',line:3,column:1});
      assert.equal(report.check.unresolvedOperations, 0);
      assert.equal(report.check.explainedWrapperBodies, 1);
      assert.equal(report.operations.find(x=>x.algorithm==='SHA-384').wrapperTrace.length,1);
      assert.match(report.scannerBuild, /^[a-f0-9]{64}$/);
    }
    for (const source of [
      "export const digest = s => h(s);\ndigest('sha384');",
      "const digest = s => h(s);\nexport {digest}; digest('sha384');",
      "const digest = s => h(s);\nescape(digest); digest('sha384');",
      "const digest = s => h(s);\ndigest('sha384'); digest(dynamic);",
      "function digest(s){return h(s)}\ndigest(dynamic);",
      "const digest = s => h(s);\nfunction outer(){digest('sha384');}",
      "const digest = s => h(s);\neval(source); digest('sha384');",
      "const digest = s => h(s);\nif (condition) digest('sha384');",
      "const digest = s => h(s);\nconst result = digest('sha384');"
    ]) {
      const {code,report} = await run(source);
      assert.equal(code,2,source);
      assert.equal(report.check.explainedWrapperBodies,0,source);
      assert.ok(report.check.unresolvedOperations>0,source);
    }
    await writeFile(join(root,'policy.json'), JSON.stringify({version:'test',statuses:{'SHA-384':'blocked'}}));
    await writeFile(join(root,'a.mjs'),prefix+"function digest(s){return h(s)}\ndigest('sha384');");
    const blocked=spawnSync(process.execPath,[cli,'check',root,'--policy',join(root,'policy.json')],{encoding:'utf8'});
    assert.equal(blocked.status,1);
    assert.equal(JSON.parse(blocked.stdout).blockedOperations.length,1);
  } finally {await rm(root,{recursive:true,force:true});}
});

test('CX-007 scanner fingerprints distinguish code changes at the same nominal version without Git', async () => {
  const root = await mkdtemp(join(tmpdir(),'cb-build-'));
  try {
    await mkdir(join(root,'packages','scanner'),{recursive:true});
    await writeFile(join(root,'package.json'),'{"version":"0.1.0"}');
    await writeFile(join(root,'packages','scanner','index.js'),'export const value=1;');
    const before=await scannerBuild(root,'5.8.3');
    assert.match(before,/^[a-f0-9]{64}$/);
    assert.equal(await scannerBuild(root,'5.8.3'),before);
    await writeFile(join(root,'packages','scanner','index.js'),'export const value=2;');
    const after=await scannerBuild(root,'5.8.3');
    assert.notEqual(before,after);
    assert.notEqual(await scannerBuild(root,'5.8.4'),after);
    const report={schemaVersion:'1.1',scannerVersion:'0.1.0',scannerBuild:before,findings:[],operations:[]};
    assert.ok(compareReports(report,{...report,scannerBuild:after}).warnings.includes('Scanner build differs between reports'));
    assert.ok(compareReports(report,{...report,scannerBuild:undefined}).warnings.includes('Scanner build identity missing or invalid'));
    assert.ok(!compareReports(report,report).warnings.some(x=>x.includes('Scanner build')));
    assert.ok(toCbom(report).properties.some(x=>x.name==='cryptobridge:scanner-build'&&x.value===before));
    assert.ok(toCbomXml(report).includes(before));
    assert.ok(!toCbom({...report,scannerBuild:'invalid'}).properties.some(x=>x.name==='cryptobridge:scanner-build'));
  } finally {await rm(root,{recursive:true,force:true});}
});
