import assert from 'node:assert/strict';
import {test} from 'node:test';
import {buildDraft} from '../scripts/portal-public-sbom-draft.js';
function fixture(){
 const hash='a'.repeat(64);
 const records=Array.from({length:61},(_,i)=>({path:'src/.vercel/output/static/'+(i<9?'_next/static/chunks/':'docs/')+i+'.js',sha256:hash,bytes:1,outcome:'uid-matched'}));
 const report={matched:61,deployment:'test',results:records};
 const comparison={exact:61,extra:[],results:records.map(r=>({path:r.path.replace('src/.vercel/output/static/',''),outcome:'exact',actualSha256:hash}))};
 const attribution={expected:9,matchedOutputs:9,graphSha256:hash,outputs:records.slice(0,9).map(r=>({...r,outputRecords:1,coverage:['exact'],parts:[{kind:'vendored',name:'react',version:null,parent:'next',parentVersion:'16.5.1',records:1}]}))};
 return {report,comparison,attribution};
}
test('draft preserves all file hashes, unknown vendor version and incomplete composition',()=>{
 const {report,comparison,attribution}=fixture();
 const d=buildDraft(report,comparison,attribution);
 assert.equal(d.components.filter(c=>c.type==='file').length,61);
 const libs=d.components.filter(c=>c.type==='library');
 assert.equal(libs.length,1);
 assert.equal(Object.hasOwn(libs[0],'version'),false);
 assert.equal(d.compositions[0].aggregate,'incomplete');
 assert.throws(()=>buildDraft(report,{...comparison,exact:60},attribution));
 assert.throws(()=>buildDraft(report,comparison,{...attribution,matchedOutputs:8}));
});
