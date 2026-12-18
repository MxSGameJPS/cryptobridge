// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Saulo Pavanello
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Readable } from 'node:stream';
import { buffer } from 'node:stream/consumers';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';

const root=resolve(process.argv[2]);
const require=createRequire(join(root,'package.json'));
const tar=require('tar');
const workspace=await mkdtemp(join(tmpdir(),'cb-toolchain-fixture-'));
const originalCwd=process.cwd();
const packageDir=join(workspace,'package');
await mkdir(packageDir);
await writeFile(join(packageDir,'package.json'),JSON.stringify({name:'cb-stage-fixture',version:'1.0.0'}));
await writeFile(join(packageDir,'index.js'),'export const fixture=1;');
const archive=await buffer(tar.c({cwd:workspace,gzip:true},['package']));
const missing=await buffer(tar.c({cwd:workspace,gzip:true},['package/index.js']));
const fixtureId='12345678-1234-1234-1234-123456789abc';

try {
  await test('stage download reads and preserves synthetic archive; rejects missing manifest', async()=>{
    const mockPath=require.resolve('npm-registry-fetch');
    const original=require(mockPath);
    let response=archive;
    const seen=[];
    require.cache[mockPath].exports=async (url)=>{
      seen.push(url);
      return {arrayBuffer:async()=>response};
    };
    try {
      const Stage=require(join(root,'lib/commands/stage/download.js'));
      const result=join(workspace,'stage');await mkdir(result);process.chdir(result);
      const command=new Stage({flatOptions:{},config:{validate(){},get(name){return name==='json';}}});
      await command.exec([fixtureId]);
      const file='cb-stage-fixture-1.0.0-'+fixtureId+'.tgz';
      assert.deepEqual(await readFile(join(result,file)),archive);
      response=missing;
      await assert.rejects(command.exec([fixtureId]),/Could not read package.json/);
      assert.deepEqual(await readdir(result),[file]);
      assert.deepEqual(seen,Array(2).fill('/-/stage/'+fixtureId+'/tarball'));
    } finally {
      require.cache[mockPath].exports=original;
      process.chdir(originalCwd);
    }
  });
  await test('release-age exclusions and TUF delegation stay bounded',()=>{
    const {isReleaseAgeExcluded,trustedSpecName}=require(join(root,'node_modules/@npmcli/arborist/lib/release-age-exclude.js'));
    const spec=require('npm-package-arg');
    assert.equal(isReleaseAgeExcluded('@trusted/pkg',['@trusted/*']),true);
    assert.equal(isReleaseAgeExcluded('@other/pkg',['@trusted/*']),false);
    for(const pattern of ['!foo','#foo','@(foo|bar)']) {
      assert.equal(isReleaseAgeExcluded('other',[pattern]),false);
    }
    assert.equal(trustedSpecName(spec('trusted@npm:untrusted@1.0.0')),'untrusted');
    assert.equal(isReleaseAgeExcluded(trustedSpecName(spec('trusted@npm:untrusted@1.0.0')),['trusted']),false);
    const {DelegatedRole}=require(join(root,'node_modules/@tufjs/models/dist/role.js'));
    const role=new DelegatedRole({name:'fixture',keyIDs:['fixture'],threshold:1,terminating:false,paths:['safe/*.tgz']});
    assert.equal(role.isDelegatedPath('safe/good.tgz'),true);
    for(const path of ['unsafe/good.tgz','safe/nested/good.tgz','safe/good.zip','safe2/good.tgz']) {
      assert.equal(role.isDelegatedPath(path),false);
    }
  });
  await test('workspace discovery honors exclusions and overrides',async()=>{
    const cwd=join(workspace,'workspaces');await mkdir(cwd);
    for(const name of ['a','b','c']) {
      const dir=join(cwd,'packages',name); await mkdir(dir,{recursive:true});
      await writeFile(join(dir,'package.json'),JSON.stringify({name:'fixture-'+name,version:'1.0.0'}));
    }
    const map=require('@npmcli/map-workspaces');
    const selected=await map({cwd,pkg:{workspaces:['packages/*','!packages/b']}});
    assert.deepEqual([...selected.keys()].sort(),['fixture-a','fixture-c']);
    const restored=await map({cwd,pkg:{workspaces:['packages/*','!packages/b','packages/b']}});
    assert.deepEqual([...restored.keys()].sort(),['fixture-a','fixture-b','fixture-c']);
  });
  await test('package-json discovery and cache glob stay inside selected trees',async()=>{
    const dir=join(workspace,'normalize');await mkdir(join(dir,'bin'),{recursive:true});
    await mkdir(join(dir,'man'),{recursive:true});
    await writeFile(join(dir,'package.json'),JSON.stringify({name:'fixture-normalize',version:'1.0.0',directories:{bin:'bin',man:'man'}}));
    await writeFile(join(dir,'bin','tool.js'),'console.log(1);');
    await writeFile(join(dir,'bin','.hidden'),'not exported');
    await writeFile(join(dir,'man','tool.1'),'synthetic manual');
    await writeFile(join(dir,'man','ignored.txt'),'not a manual');
    await writeFile(join(dir,'README.md'),'synthetic readme');
    await writeFile(join(dir,'binding.gyp'),'{}');
    const Pkg=require('@npmcli/package-json');
    const prepared=(await Pkg.prepare(dir)).content;
    assert.deepEqual(prepared.bin,{'tool.js':'bin/tool.js'});
    assert.deepEqual(prepared.man,['man/tool.1']);
    assert.equal(prepared.gypfile,true);
    assert.equal(prepared.scripts.install,'node-gyp rebuild');
    const cacheGlob=require(join(root,'node_modules/cacache/lib/util/glob.js'));
    const paths=await cacheGlob('bin\\*.js',{cwd:dir});
    assert.deepEqual(paths,['bin/tool.js']);
  });
  await test('offline npm pack, install, diff and query preserve boundaries',async()=>{
    const home=join(workspace,'consumer-home');await mkdir(home);
    const dir=join(workspace,'pack-fixture');await mkdir(dir);
    await mkdir(join(dir,'lib'));
    await writeFile(join(dir,'package.json'),JSON.stringify({name:'fixture-pack',version:'1.0.0',files:['lib/**'],scripts:{prepack:'exit 99'}}));
    await writeFile(join(dir,'lib','public.js'),'export const fixture=1;');
    await writeFile(join(dir,'lib','secret.txt'),'not for distribution');
    await writeFile(join(dir,'lib','.npmignore'),'secret.txt\n');
    await writeFile(join(dir,'.npmrc'),'# synthetic private config');
    const out=join(workspace,'pack-out');await mkdir(out);
    const run=(args,cwd)=>{
      const result=spawnSync(process.execPath,[join(root,'bin','npm-cli.js'),...args],
        {cwd,env:{PATH:'/usr/bin:/bin',HOME:home,LANG:'C.UTF-8',npm_config_cache:join(home,'cache'),npm_config_update_notifier:'false'},
          encoding:'utf8',timeout:60000,maxBuffer:2*1024*1024});
      assert.ifError(result.error);assert.equal(result.status,0,result.stderr);return result.stdout;
    };
    const packed=JSON.parse(run(['pack','--offline','--ignore-scripts','--json','--pack-destination',out],dir))['fixture-pack'];
    assert.deepEqual(packed.files.map(x=>x.path).sort(),['lib/public.js','package.json']);
    const archivePath=join(out,packed.filename);
    const target=join(workspace,'consumer');await mkdir(target);
    await writeFile(join(target,'package.json'),JSON.stringify({name:'fixture-consumer',version:'1.0.0',private:true}));
    run(['install','--offline','--ignore-scripts','--no-audit','--no-fund',archivePath],target);
    const installed=join(target,'node_modules','fixture-pack');
    assert.equal(await readFile(join(installed,'lib','public.js'),'utf8'),'export const fixture=1;');
    assert.deepEqual(await readdir(join(installed,'lib')),['public.js']);
    const results=JSON.parse(run(['query',':path(node_modules/fixture-*)','--offline'],target));
    assert.deepEqual(results.map(x=>x.name),['fixture-pack']);
    const diff=run(['diff','--offline','--ignore-scripts','--diff='+installed,'--diff='+installed,'--diff-name-only'],target);
    assert.equal(diff.trim(),'');
  });
  await test('node-gyp streamed header extraction preserves checksum and rejects mismatches',async()=>{
    const folder=join(workspace,'node-v24.0.0');
    await mkdir(join(folder,'include','node'),{recursive:true});
    await writeFile(join(folder,'include','node','fixture.h'),'/* synthetic header */\n');
    await writeFile(join(folder,'include','node','ignored.txt'),'not a header');
    const headers=await buffer(tar.c({cwd:workspace,gzip:true},['node-v24.0.0']));
    const digest=createHash('sha256').update(headers).digest('hex');
    const downloadPath=join(root,'node_modules/node-gyp/lib/download.js');
    const download=require(downloadPath);
    const original=download.download;
    let checksum=digest, rollback=0, requests=[];
    download.download=async(_gyp,url)=>{
      requests.push(url);
      if(url.endsWith('SHASUMS256.txt')) return {status:200,text:async()=>checksum+'  node-v24.0.0-headers.tar.gz\n'};
      assert.ok(url.endsWith('node-v24.0.0-headers.tar.gz'),url);
      return {status:200,body:Readable.from([headers.subarray(0,3),headers.subarray(3,11),headers.subarray(11)])};
    };
    try {
      const install=require(join(root,'node_modules/node-gyp/lib/install.js'));
      const devDir=join(workspace,'dev');
      const gyp={opts:{target:'24.0.0'},devDir,package:{installVersion:11},commands:{remove:async([version])=>{rollback++;await rm(join(devDir,version),{recursive:true,force:true});}}};
      await install(gyp,[]);
      const installed=join(devDir,'24.0.0','include','node');
      assert.equal(await readFile(join(installed,'fixture.h'),'utf8'),'/* synthetic header */\n');
      assert.deepEqual(await readdir(installed),['fixture.h']);
      assert.equal(await readFile(join(devDir,'24.0.0','installVersion'),'utf8'),'11\n');
      checksum='0'.repeat(64);
      await assert.rejects(install(gyp,[]),/not match remote/);
      assert.equal(rollback,1);
      assert.deepEqual(await readdir(devDir),[]);
      assert.equal(requests.length,4);
    } finally {download.download=original;}
  });
} finally {
  process.chdir(originalCwd);
  await rm(workspace,{recursive:true,force:true});
}
