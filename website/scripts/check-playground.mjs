import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { Script } from 'node:vm';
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

const workerUrl = new URL('../public/playground/worker.mjs', import.meta.url);
const workerSource = await readFile(workerUrl, 'utf8');
const record = JSON.parse(await readFile(new URL('../public/playground/build-record.json', import.meta.url), 'utf8'));
const adapter = await readFile(new URL('../public/playground/bridge.mjs', import.meta.url));
assert.equal(record.adapterBlob, '0d3cfa08c76877c622eeec73d64ef6aea32304de');
assert.equal(record.adapterSha256, createHash('sha256').update(adapter).digest('hex'));
assert.equal(record.workerSha256, createHash('sha256').update(workerSource).digest('hex'));
assert.equal(record.workerBytes, Buffer.byteLength(workerSource));
assert.ok(record.workerBytes <= 24 * 1024);
assert.doesNotMatch(workerSource, /^\s*(?:import|export)\b/m);
assert.doesNotMatch(workerSource, /\bimport\s*\(/);
const script = new Script(workerSource, { filename: 'generated-playground-worker' });
async function executeWorker(request) {
  let listener;
  let closed = 0;
  const replies = [];
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'self');
  Object.defineProperty(globalThis, 'self', { configurable: true, value: {
    addEventListener(type, callback, options) {
      assert.equal(type, 'message');
      assert.deepEqual(options, { once: true });
      assert.equal(listener, undefined);
      listener = callback;
    },
    postMessage(result) { replies.push(result); },
    close() { closed++; }
  } });
  try {
    script.runInThisContext();
    assert.equal(typeof listener, 'function');
    await listener({ data: request });
    assert.equal(replies.length, 1);
    assert.equal(closed, 1);
    return replies[0];
  } finally {
    if (previous) Object.defineProperty(globalThis, 'self', previous);
    else delete globalThis.self;
  }
}
for (const suite of suites) {
  const result = await executeWorker({ experiment: 'signature', suite });
  assert.equal(result.status, 'passed');
  assert.equal(result.suite, suite);
  assert.equal(result.revision, revision);
  assert.equal(result.original, true);
  assert.equal(result.tampered, false);
  assert.equal(result.wrongKey, false);
  assert.equal(result.nonExtractable, true);
  assert.match(result.signature, /^[a-f0-9]{128}$/);
}
assert.deepEqual(await executeWorker({ experiment: 'signature', suite: 'rsa' }), { status: 'invalid-request' });
console.log('Generated worker integrity, both signature suites and rejected request: PASS');

const subtle = globalThis.crypto.subtle;
const nativeGenerate = subtle.generateKey;
const previousGenerate = Object.getOwnPropertyDescriptor(subtle, 'generateKey');
let generationCalls = 0;
let failGeneration = false;
Object.defineProperty(subtle, 'generateKey', { configurable: true, value(...args) {
  generationCalls++;
  if (failGeneration) return Promise.reject(new DOMException('Synthetic failure', 'OperationError'));
  return nativeGenerate.apply(this, args);
} });
try {
  for (const suite of suites) {
    generationCalls = 0;
    const result = await executeWorker({ experiment: 'signature', suite });
    assert.equal(result.status, 'passed');
    assert.equal(result.wrongKey, false);
    assert.equal(result.nonExtractable, true);
    assert.equal(generationCalls, 1, 'Only the signing key pair needs generation');
    generationCalls = 0;
    failGeneration = true;
    assert.deepEqual(await executeWorker({ experiment: 'signature', suite }), { status: 'unknown', stage: 'generate', error: 'OperationError' });
    assert.equal(generationCalls, 1, 'Native generation failure must never trigger a retry');
    failGeneration = false;
  }
} finally {
  if (previousGenerate) Object.defineProperty(subtle, 'generateKey', previousGenerate);
  else delete subtle.generateKey;
}
console.log('Single generation, distinct public-key negative case and fail-closed native error: PASS');
