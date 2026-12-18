// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Saulo Pavanello
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { digest, readEvidence, readJson, inventory } from './preview-evidence-files.js';

const configPath = 'scripts/toolchain-candidate/npm-inputs.json';
const builderPath = 'scripts/toolchain-candidate/build-npm.py';
const invocation = 'python3 "$root/scripts/toolchain-candidate/build-npm.py" "$work/npm-cache" "$tool" --download';
const sha512 = /^[a-f0-9]{128}$/;

function mode(root) {
  const source=readEvidence(root,'scripts/preview-npm12.sh').toString('utf8');
  const legacy=[...source.matchAll(/^npm_archive="\$tool\/npm-([0-9]+\.[0-9]+\.[0-9]+)\.tgz"$/gm)];
  const candidate=source.split('\n').filter(line=>line===invocation);
  const pin=[...source.matchAll(/^npm_integrity='([a-f0-9]{128})'$/gm)];
  assert.equal(pin.length,1,'Expected one npm bootstrap hash pin');
  assert.equal(legacy.length+candidate.length,1,'Unknown or ambiguous npm bootstrap mode');
  return {variant:candidate.length===1, version:legacy[0]?.[1], sha512:pin[0][1]};
}

export function npmPreviewSourcePaths(root) {
  return mode(root).variant ? [configPath, builderPath,
    'scripts/toolchain-candidate/npm-inputs.json.license',
    'scripts/toolchain-candidate/check-intelligence.mjs',
    'scripts/toolchain-candidate/check-npm-contracts.mjs',
    'scripts/check-dependency-intelligence.js',
    'scripts/check-dependency-audit.js'] : [];
}

function verifyRecordedVersion(out, bootstrap, version) {
  assert.equal(readEvidence(out,'npm12/npm-bootstrap.sha512').toString('utf8'),bootstrap.sha512+'  '+bootstrap.path+'\n');
  assert.equal(readEvidence(out,'npm12/npm-version.txt').toString('utf8'),version+'\n');
}

export function inspectNpmPreview(root,out,work) {
  const pin=mode(root);
  if (!pin.variant) {
    const path='npm-'+pin.version+'.tgz';
    const bootstrap=digest(path,readEvidence(work,'npm-tool/'+path));
    assert.equal(bootstrap.sha512,pin.sha512);
    verifyRecordedVersion(out,bootstrap,pin.version);
    return {npmBootstrap:bootstrap};
  }
  const config=readJson(root,configPath);
  assert.equal(config.status,'experimental-only');
  assert.equal(config.npm.sha512,pin.sha512);
  assert.match(config.npm.version,/^\d+\.\d+\.\d+$/);
  assert.equal(config.npm.variantVersion,config.npm.version+'+cryptobridge.1');
  const inputs=[{url:config.npm.url,hash:pin.sha512},...Object.values(config.packages).map(item=>{
    assert.match(item.integrity,/^sha512-[A-Za-z0-9+/]{86}==$/);
    return {url:item.resolved,hash:Buffer.from(item.integrity.slice(7),'base64').toString('hex')};
  })];
  const materials = new Map();
  for (const {url,hash} of inputs) {
    assert.match(hash,sha512);
    assert.match(url,/^https:\/\/registry\.npmjs\.org\/[A-Za-z0-9@._/-]+\.tgz$/);
    const previous=materials.get(hash);
    if(previous) { assert.equal(previous.url,url); continue; }
    const entry=digest(hash+'.tgz',readEvidence(work,'npm-cache/'+hash+'.tgz',32*1024*1024));
    assert.equal(entry.sha512,hash,'Reconstructed npm material hash mismatch');
    materials.set(hash,{...entry,url});
  }
  assert.deepEqual(inventory(join(work,'npm-cache')),[...materials.values()].map(item=>item.path).sort());
  const original=materials.get(pin.sha512);
  const bootstrap={path:'npm-'+config.npm.version+'.tgz',bytes:original.bytes,sha256:original.sha256,sha512:original.sha512};
  verifyRecordedVersion(out,bootstrap,config.npm.variantVersion);
  const report=readJson(work,'npm-tool/inventory.json');
  assert.equal(report.status,'experimental-only');
  assert.deepEqual(report.tree,config.expectedTree);
  const actual=JSON.parse(execFileSync('python3',['-I','-B','-c',
    'import json,pathlib,runpy,sys; f=runpy.run_path(sys.argv[1])["tree_inventory"]; t,i=f(pathlib.Path(sys.argv[2])); print(json.dumps({"tree":t,"identities":i}))',
    join(root,builderPath),join(work,'npm-tool/package')],{encoding:'utf8',timeout:30000,maxBuffer:4*1024*1024}));
  assert.deepEqual(actual.tree,report.tree,'Reconstructed npm tree differs');
  assert.deepEqual(actual.identities,report.identities,'Reconstructed npm identities differ');
  assert.deepEqual(actual.identities.filter(x=>x.name==='npm').map(x=>x.version),[config.npm.variantVersion]);
  return {npmBootstrap:bootstrap,npmCandidate:{version:config.npm.variantVersion,
    tree:actual.tree,inventory:digest('npm-tool/inventory.json',readEvidence(work,'npm-tool/inventory.json')),
    sources:[...materials.values()]}};
}
