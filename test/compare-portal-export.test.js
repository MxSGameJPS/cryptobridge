import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {compareExport} from '../scripts/compare-portal-export.js';
const report=JSON.parse(readFileSync('reviews/osps-public-0.1.0/portal-verification.json','utf8'));
const files=report.results.filter(r=>r.outcome==='uid-matched').map(r=>({path:r.path.replace('src/.vercel/output/static/',''),sha256:r.sha256,bytes:r.bytes}));
test('matches only exact path, digest and byte length',()=>{
  assert.equal(compareExport(report,files).exact,61);
  const modified=structuredClone(files);modified[0].sha256='0'.repeat(64);
  assert.equal(compareExport(report,modified).exact,60);
  assert.equal(compareExport(report,modified.slice(1)).results.filter(r=>r.outcome==='missing').length,1);
  assert.deepEqual(compareExport(report,[...files,{path:'extra.js',sha256:'0'.repeat(64),bytes:1}]).extra,['extra.js']);
  assert.throws(()=>compareExport(report,[...files,files[0]]));
});
