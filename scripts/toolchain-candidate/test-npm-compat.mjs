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
