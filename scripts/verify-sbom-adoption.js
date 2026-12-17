import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
const root='reviews/osps-public-0.1.0';
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const adoption=JSON.parse(readFileSync(join(root,'sbom-adoption.json')));
const prior=JSON.parse(readFileSync(join(root,'document-digests.json'))).documentHashes;
assert.equal(adoption.status,'adopted');
assert.equal(adoption.date,'2026-12-17');
assert.equal(adoption.documents.length,2);
const expected=[
 ['toolkit.public.sbom.json','cryptobridge-research','10dcc13c5333e20231c51746f19952c7ffd350fb8be26089a2785407ec0ce380',['pkg:npm/typescript@5.8.3']],
 ['runtime.public.sbom.json','cryptobridge-runtime-research','7ac2740e7147ff411b0ec57b04e0d225ace2c8ce13cb6827a7842e08849db0ee',[]]
];
for(const [file,pkg,archiveHash,dependencies] of expected){
 const record=adoption.documents.find(d=>d.file===file);
 assert.ok(record);
 const bytes=readFileSync(join(root,file));
 assert.equal(sha(bytes),prior[file]);
 assert.equal(record.documentSha256,prior[file]);
 assert.equal(record.archiveSha256,archiveHash);
 assert.equal(record.package,pkg);
 assert.equal(record.version,'0.1.0');
 assert.equal(record.registry,'https://www.npmjs.com/package/'+pkg+'/v/0.1.0');
 assert.equal(record.archive,'https://registry.npmjs.org/'+pkg+'/-/'+pkg+'-0.1.0.tgz');
 assert.equal(record.document,'https://github.com/MxSGameJPS/CryptoBridge/blob/4e0688477d84e8cd269ec2b9c1eba44217d131fe/'+root+'/'+file);
 assert.deepEqual(record.dependencies,dependencies);
 const doc=JSON.parse(bytes),component=doc.metadata.component;
 assert.equal(doc.bomFormat,'CycloneDX');
 assert.equal(doc.specVersion,'1.6');
 assert.equal(component.purl,'pkg:npm/'+pkg+'@0.1.0');
 assert.equal(component.hashes.find(h=>h.alg==='SHA-256').content,archiveHash);
 assert.deepEqual(doc.dependencies.find(d=>d.ref===component['bom-ref']).dependsOn,dependencies);
 if(process.argv[2]){
  const archive=readFileSync(join(process.argv[2],pkg+'-0.1.0.tgz'));
  assert.equal(sha(archive),archiveHash);
  assert.equal(createHash('sha512').update(archive).digest('hex'),component.hashes.find(h=>h.alg==='SHA-512').content);
 }
 console.log(JSON.stringify({file,documentSha256:sha(bytes),archiveSha256:archiveHash,dependencies,archiveReverified:Boolean(process.argv[2])}));
}
