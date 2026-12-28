import assert from 'node:assert/strict';
import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { inventory } from '../packages/inventory/index.js';

async function fixture(path, blob, maxBytes) {
  const source = await readFile(path);
  assert.ok(source.length <= maxBytes);
  assert.equal(createHash('sha1').update('blob ' + source.length + '\0').update(source).digest('hex'), blob);
  return source;
}

const [yarnManifest, yarnLock, webpackManifest, webpackLock] = process.argv.slice(2);
if (!webpackLock) throw new Error('Supply both pinned upstream manifests and lockfiles');

const inputs = await Promise.all([
  fixture(yarnManifest, '8b749fd3d93add621ce34a0963c23b89c2aa0c4d', 1024 * 1024),
  fixture(yarnLock, 'f432c813e6ac9973a923528b0411682a006884be', 8 * 1024 * 1024),
  fixture(webpackManifest, 'dd30c9e1a0ff19458da97e8b8b050faacdbf0be6', 1024 * 1024),
  fixture(webpackLock, '8ebb0a32df266a1a106167ea9b580940bf86b6f6', 8 * 1024 * 1024)
]);

const digests = [
  '549eae42b2e80f56784b7fb5ea1ec991ee1a91680845557e2e337e52a192a544',
  '80653a1a393d3747fc6aefe19d3feafc2a9f8249ba843d25c26273020b721cd9',
  '14bc89a13a95273936017342fdb638096696ea422dc9758ea9e83fdeee465fd8',
  '9638735aba2bf74e83c71035e243ad2fd447c26fd3a063df8a253ef7380629bc'
];
assert.deepEqual(inputs.map(source => createHash('sha256').update(source).digest('hex')), digests);

const prefix = ['node-libs-browser@^2.2.1', 'crypto-browserify@^3.11.0', 'browserify-sign@^4.0.0'];
const expected = [
  { name: 'asn1.js', version: '4.10.1', path: [...prefix, 'parse-asn1@^5.0.0', 'asn1.js@^4.0.0'] },
  { name: 'cookie-signature', version: '1.0.6', path: ['express@~4.16.4', 'cookie-signature@1.0.6'] },
  { name: 'elliptic', version: '6.5.2', path: [...prefix, 'elliptic@^6.0.0'] },
  { name: 'hash.js', version: '1.1.7', path: [...prefix, 'elliptic@^6.0.0', 'hash.js@^1.0.0'] },
  { name: 'tweetnacl', version: '0.14.5', path: ['coveralls@^3.0.2', 'request@^2.83.0', 'http-signature@~1.2.0', 'sshpk@^1.7.0', 'tweetnacl@^0.14.3'] }
];

const root = await mkdtemp(join(tmpdir(), 'cryptobridge-classic-graph-reference-'));
try {
  await writeFile(join(root, 'package.json'), inputs[0]);
  await writeFile(join(root, 'yarn.lock'), inputs[1]);
  assert.ok(Object.keys(JSON.parse(inputs[0]).resolutions).length);
  const declined = await inventory(root);
  assert.equal(declined.lockfileGraphs, undefined);
  assert.equal(declined.lockfilePackages.length, 4);
  assert.deepEqual(declined.lockfiles, [{ file: 'yarn.lock', status: 'partial' }]);
  assert.equal(declined.graph, null);

  await writeFile(join(root, 'package.json'), inputs[2]);
  await writeFile(join(root, 'yarn.lock'), inputs[3]);
  const result = await inventory(root);
  assert.deepEqual(result.lockfiles, [{ file: 'yarn.lock', status: 'partial' }]);
  assert.deepEqual(result.resolved, []);
  assert.equal(result.graph, null);
  const graph = result.lockfileGraphs[0];
  assert.equal(graph.status, 'partial');
  assert.ok(graph.traces.every(trace => trace.reachable));
  const observed = graph.traces.map(({ name, version, path }) => ({ name, version, path }));
  assert.deepEqual(observed, expected);
  assert.doesNotMatch(JSON.stringify(graph), /https?:\/\/|sha512-|node_modules/);
  console.log(JSON.stringify({
    fixtures: [
      { repository: 'yarnpkg/yarn', revision: '740c38c3a962c30ddb344a919bbfb7065620714b', overrideGraphDeclined: true },
      { repository: 'webpack/webpack', revision: '444e59f8a427f94f0064cae6765e5a3c4b78596d', expected, observed }
    ],
    inputs: inputs.map(source => ({ bytes: source.length, sha256: createHash('sha256').update(source).digest('hex') })),
    coverage: 'partial',
    recordCount: graph.recordCount,
    edgeCount: graph.edgeCount,
    unresolvedCount: graph.unresolvedCount,
    unsupportedCount: graph.unsupportedCount
  }, null, 2));
} finally {
  await rm(root, { recursive: true, force: true });
}
