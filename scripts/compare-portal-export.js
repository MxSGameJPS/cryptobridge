import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, lstatSync } from 'node:fs';
import { resolve, relative, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

const prefix = 'src/.vercel/output/static/';
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export function compareExport(report, files) {
  assert.equal(report.matched,61);
  assert.equal(report.workerMatches,true);
  const expected = report.results.filter(row=>row.outcome==='uid-matched');
  assert.equal(expected.length,61);
  const byPath = new Map(files.map(file=>[file.path,file]));
  assert.equal(byPath.size,files.length);
  const results = expected.map(row=>{
    assert.ok(row.path.startsWith(prefix));
    assert.match(row.sha256,/^[a-f0-9]{64}$/);
    const path=row.path.slice(prefix.length);
    const candidate=byPath.get(path);
    const outcome=candidate?.sha256===row.sha256 && candidate.bytes===row.bytes ? 'exact' : candidate ? 'different' : 'missing';
    return {path,expectedSha256:row.sha256,actualSha256:candidate?.sha256??null,outcome};
  });
  const expectedPaths=new Set(results.map(row=>row.path));
  return {exact:results.filter(row=>row.outcome==='exact').length,expected:61,results,
    extra:files.filter(file=>!expectedPaths.has(file.path)).map(file=>file.path).sort()};
}
export function inventoryExport(root) {
  const files=[];
  function walk(directory) {
    for(const entry of readdirSync(directory,{withFileTypes:true})){
      const path=resolve(directory,entry.name);
      assert.ok(!entry.isSymbolicLink(),'Unexpected symbolic link');
      if(entry.isDirectory())walk(path);
      else {
        assert.ok(entry.isFile());
        const stat=lstatSync(path);
        assert.ok(stat.size<=8*1024*1024);
        const bytes=readFileSync(path);
        assert.ok(files.length<1024);
        files.push({path:relative(root,path).split(sep).join('/'),bytes:bytes.length,sha256:sha256(bytes)});
      }
    }
  }
  walk(root);
  return files.sort((a,b)=>a.path.localeCompare(b.path));
}
if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  const report=JSON.parse(readFileSync('reviews/osps-public-0.1.0/portal-verification.json','utf8'));
  const result=compareExport(report,inventoryExport(resolve(process.argv[2])));
  console.log(JSON.stringify({candidateRevision:'b80a3fa886b59b5fa1099aa42cafaa5a073c6807',...result,
    scope:'Fresh candidate build versus recorded public response bytes; not historical build attestation or dependency attribution'},null,2));
  if(result.exact!==61||result.extra.length)process.exitCode=1;
}
