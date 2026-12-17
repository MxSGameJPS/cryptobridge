import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { Script } from 'node:vm';

const url = path => new URL(path, import.meta.url);
const source = await readFile(url('../../packages/bridge/webcrypto.js'));
const blob = createHash('sha1').update('blob ' + source.length + '\0').update(source).digest('hex');
assert.equal(blob, '0d3cfa08c76877c622eeec73d64ef6aea32304de', 'Review adapter provenance before updating the Playground');

function replaceOnce(text, before, after) {
  assert.equal(text.split(before).length, 2, 'Unexpected module boundary: ' + before);
  return text.replace(before, after);
}

function scope(name, body, exported) {
  assert.doesNotMatch(body, /^\s*(?:import|export)\b/m, 'Unexpected module declaration in ' + name);
  assert.doesNotMatch(body, /\bimport\s*\(/, 'Dynamic import is not allowed in the worker');
  return 'const ' + name + ' = (() => {\n' + body + '\nreturn { ' + exported + ' };\n})();\n';
}

const adapter = replaceOnce(replaceOnce(source.toString('utf8'),
  'export function createWebCryptoBridge', 'function createWebCryptoBridge'),
  'export async function webCryptoCapabilities', 'async function webCryptoCapabilities');
let protocol = await readFile(url('../public/playground/protocol.mjs'), 'utf8');
for (const declaration of ['const suites', 'const revision', 'const fixtureText', 'function validRequest', 'function operationFailure', 'function validateResult']) {
  protocol = replaceOnce(protocol, 'export ' + declaration, declaration);
}
let experiment = await readFile(url('../public/playground/experiment.mjs'), 'utf8');
experiment = replaceOnce(experiment, "import { createWebCryptoBridge } from './bridge.mjs';", 'const { createWebCryptoBridge } = adapterModule;');
experiment = replaceOnce(experiment, "import { validRequest, suites, revision, fixtureText, operationFailure } from './protocol.mjs';", 'const { validRequest, suites, revision, fixtureText, operationFailure } = protocolModule;');
experiment = replaceOnce(experiment, 'export { validRequest, suites, revision };', '');
experiment = replaceOnce(experiment, 'export async function runExperiment', 'async function runExperiment');
let entry = await readFile(url('../lib/playground-worker.mjs'), 'utf8');
entry = replaceOnce(entry, "import { runExperiment } from '../public/playground/experiment.mjs';", 'const { runExperiment } = experimentModule;');
assert.doesNotMatch(entry, /^\s*(?:import|export)\b/m);
assert.doesNotMatch(entry, /\bimport\s*\(/);

const bundle = "'use strict';\n(() => {\n" +
  scope('adapterModule', adapter, 'createWebCryptoBridge') +
  scope('protocolModule', protocol, 'validRequest, suites, revision, fixtureText, operationFailure') +
  scope('experimentModule', experiment, 'runExperiment') + entry + '\n})();\n';
new Script(bundle, { filename: 'worker.mjs' });
assert.ok(Buffer.byteLength(bundle) <= 24 * 1024, 'Playground worker exceeds 24 KiB source budget');
const sha256 = value => createHash('sha256').update(value).digest('hex');
const record = { adapterBlob: blob, adapterSha256: sha256(source), workerSha256: sha256(bundle), workerBytes: Buffer.byteLength(bundle) };
await writeFile(url('../public/playground/bridge.mjs'), source);
await writeFile(url('../public/playground/worker.mjs'), bundle);
await writeFile(url('../public/playground/build-record.json'), JSON.stringify(record, null, 2) + '\n');
console.log('Self-contained Playground worker:', JSON.stringify(record));
