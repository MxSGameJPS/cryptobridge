import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { plannedFiles, compareBytes } from '../scripts/verify-public-portal.js';
const fixture = JSON.parse(readFileSync('reviews/osps-public-0.1.0/portal-deployment-inventory.json','utf8'));
test('captured inventory bounds all requests to exact public origin',()=>{
  const files=plannedFiles(fixture);
  assert.equal(files.filter(f=>f.url).length,61);
  assert.ok(files.filter(f=>f.url).every(f=>new URL(f.url).origin==='https://cryptobridge001.vercel.app'));
  for(const path of ['src/.vercel/output/static/../x','src/.vercel/output/static//evil','src/.vercel/output/static/a?x','src/.vercel/output/static/%2e%2e']){
    const altered=structuredClone(fixture);altered.files[1].path=path;
    assert.throws(()=>plannedFiles(altered));
  }
  const duplicate=structuredClone(fixture);duplicate.files[1]=duplicate.files[0];assert.throws(()=>plannedFiles(duplicate));
});
test('byte verification rejects altered and unexpected HTTP responses',()=>{
  const bytes=Buffer.from('fixture');
  const file={path:'src/.vercel/output/static/test.js',providerUid:createHash('sha1').update(bytes).digest('hex')};
  assert.equal(compareBytes(file,bytes,200).outcome,'uid-matched');
  assert.equal(compareBytes(file,Buffer.from('changed'),200).outcome,'unresolved');
  assert.equal(compareBytes(file,bytes,302).outcome,'unresolved');
  assert.equal(compareBytes(file,bytes,404).outcome,'unresolved');
  assert.equal(compareBytes({...file,path:'src/.vercel/output/static/404.html'},bytes,404).outcome,'uid-matched');
});
