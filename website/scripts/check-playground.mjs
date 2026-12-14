import assert from 'node:assert/strict';
import { validRequest, runExperiment, suites, revision } from '../public/playground/experiment.mjs';

for (const invalid of [null, [], {}, { experiment: 'signature', suite: 'rsa' }, { experiment: 'signature', suite: 'ed25519', message: 'secret' }, { experiment: 'signature', suite: {} }]) {
  assert.equal(validRequest(invalid), false);
  assert.deepEqual(await runExperiment(invalid), { status: 'invalid-request' });
}
for (const suite of suites) {
  const result = await runExperiment({ experiment: 'signature', suite });
  assert.equal(result.status, 'passed');
  assert.equal(result.original, true);
  assert.equal(result.tampered, false);
  assert.equal(result.wrongKey, false);
  assert.equal(result.nonExtractable, true);
  assert.equal(result.provider, 'web-crypto');
  assert.equal(result.revision, revision);
  assert.match(result.signature, /^[a-f0-9]{128}$/);
  assert.match(result.publicSpki, /^(?:[a-f0-9]{2}){1,1024}$/);
  assert.deepEqual(Object.keys(result).sort(), ['status','revision','suite','provider','fixture','original','tampered','wrongKey','nonExtractable','signature','publicSpki'].sort());
}
console.log('Playground signature experiments and request validation: PASS');
