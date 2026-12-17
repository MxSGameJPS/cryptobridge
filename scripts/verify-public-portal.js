import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

const origin = 'https://cryptobridge001.vercel.app';
const prefix = 'src/.vercel/output/static/';
const maxBytes = 8 * 1024 * 1024;
const digest = (algorithm, bytes) => createHash(algorithm).update(bytes).digest('hex');

export function plannedFiles(inventory) {
  assert.equal(inventory.officialHostname, new URL(origin).hostname);
  assert.equal(inventory.deployment, 'dpl_C6xMjcjUxgYCYy48RkACHiCPncE2');
  assert.equal(inventory.fileCount, 62);
  assert.equal(inventory.files.length, 62);
  assert.equal(new Set(inventory.files.map(file => file.path)).size, 62);
  return inventory.files.map(file => {
    assert.match(file.providerUid, /^[a-f0-9]{40}$/);
    if (file.path === 'src/.vercel/output/config.json') return {...file, url: null};
    assert.ok(file.path.startsWith(prefix));
    const relative = file.path.slice(prefix.length);
    const segments = relative.split('/');
    assert.ok(segments.every(part => /^[A-Za-z0-9._!$-]+$/.test(part) && part !== '.' && part !== '..'));
    const path = relative === 'index.html' ? '/' :
      ['es/index.html','pt-br/index.html'].includes(relative) ? '/' + segments[0] + '/' :
      '/' + segments.map(encodeURIComponent).join('/');
    return {...file, url: origin + path};
  });
}
export function compareBytes(file, bytes, status) {
  assert.ok(bytes.length <= maxBytes);
  const sha1 = digest('sha1', bytes);
  const sha256 = digest('sha256', bytes);
  const statusAllowed = status === 200 || (status === 404 && /\/(?:404|_not-found)(?:\/index)?\.html$/.test(file.path));
  return {path:file.path, providerUid:file.providerUid, status, bytes:bytes.length, sha1, sha256,
    outcome:statusAllowed && sha1 === file.providerUid ? 'uid-matched' : 'unresolved'};
}
async function retrieve(file) {
  if (!file.url) return {path:file.path, providerUid:file.providerUid, outcome:'not-publicly-addressable'};
  try {
    const res = await fetch(file.url,{redirect:'manual',signal:AbortSignal.timeout(15000),headers:{'accept-encoding':'identity'}});
    assert.ok(res.body);
    const chunks = []; let size = 0;
    for await (const chunk of res.body) {
      size += chunk.length;
      assert.ok(size <= maxBytes, 'Response too large');
      chunks.push(Buffer.from(chunk));
    }
    return compareBytes(file,Buffer.concat(chunks),res.status);
  } catch {
    return {path:file.path,providerUid:file.providerUid,outcome:'unverified'};
  }
}
async function main() {
  const inventory = JSON.parse(readFileSync('reviews/osps-public-0.1.0/portal-deployment-inventory.json','utf8'));
  const files = plannedFiles(inventory);
  const results = [];
  for(let i=0;i<files.length;i+=4) results.push(...await Promise.all(files.slice(i,i+4).map(retrieve)));
  const worker = results.find(r=>r.path===prefix+'playground/worker.mjs');
  const workerMatches = worker?.outcome === 'uid-matched' && worker.sha256 === inventory.playgroundBuildRecord.workerSha256 && worker.bytes === inventory.playgroundBuildRecord.workerBytes;
  const matched = results.filter(r=>r.outcome==='uid-matched').length;
  console.log(JSON.stringify({deployment:inventory.deployment,origin,matched,expectedPublicFiles:61,workerMatches,results,scope:'Public HTTP response bodies compared with provider UIDs; not a complete component SBOM or independent deployment provenance. Nonpublic config excluded.'},null,2));
  process.exitCode = matched === 61 && workerMatches ? 0 : 1;
}
if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href)main().catch(()=>{console.log(JSON.stringify({outcome:'unverified'}));process.exitCode=2;});
