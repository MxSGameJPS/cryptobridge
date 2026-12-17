import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
const root='reviews/osps-public-0.1.0';
const read=path=>readFileSync(path);
const hashes=JSON.parse(read(root+'/document-digests.json')).documentHashes;
for(const name of ['toolkit','runtime']){
  const path=name+'.public.vex.json';
  const bytes=read(root+'/'+path);
  assert.equal(createHash('sha256').update(bytes).digest('hex'),hashes[path]);
  const prior=JSON.parse(bytes), adopted=JSON.parse(read(root+'/adopted-vex/'+name+'.vex.json'));
  assert.equal(prior.version,1);
  assert.equal(adopted.version,2);
  const expected=structuredClone(prior);
  expected.version=2;
  const property=expected.metadata.properties.find(p=>p.name==='cryptobridge:assessment-status');
  assert.ok(property.value.endsWith('maintainer adoption pending'));
  property.value='Adopted by maintainer Saulo Pavanello on 2026-12-17; version-scoped assessment of findings in CB-SN-2026-12-16-01; triage and limitations preserved';
  assert.deepEqual(adopted,expected);
  assert.equal(adopted.vulnerabilities.length,3);
  console.log(name+' adopted VEX matches the verified assessment; SHA-256 '+createHash('sha256').update(read(root+'/adopted-vex/'+name+'.vex.json')).digest('hex'));
}
