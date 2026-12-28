// SPDX-FileCopyrightText: 2026 Saulo Pavanello
// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { supportedVersion } from '../packages/scanner/libraries/index.js';
import { project, both, installed, yarnClassic } from './adapter-fixtures.js';

const manifest = { name: 'fixture', version: '1.0.0', private: true };
const lock = version => installed(['nostr-tools', version]);
const k1 = { curve: 'secp256k1' };
const sha = { configuredHash: 'SHA-256' };
const part = (purpose, algorithm, parameters) => ({ purpose, algorithm, parameters });
const sig = part('signature', 'Schnorr', { ...k1, ...sha });
const ver = part('verification', 'Schnorr', { ...k1, ...sha });
const key = part('key-generation', 'secp256k1');
const ecdh = part('key-agreement', 'ECDH', k1);
const cbc = purpose => part(purpose, 'AES-CBC', { parameterSetIdentifier: '256' });
const hkdf = part('key-derivation', 'HKDF', sha);
const chacha = purpose => part(purpose, 'ChaCha20');
const mac = part('mac', 'HMAC', sha);
const sealed = [ecdh, hkdf, chacha('encryption'), mac, sig];
const current = {
  finalizeEvent: [sig], verifyEvent: [ver], generateSecretKey: [key], getEventHash: [part('hash', 'SHA-256')],
  'nip04.encrypt': [ecdh, cbc('encryption')], 'nip04.decrypt': [ecdh, cbc('decryption')],
  'nip44.getConversationKey': [ecdh, hkdf], 'nip44.encrypt': [hkdf, chacha('encryption'), mac],
  'nip44.decrypt': [hkdf, mac, chacha('decryption')], 'nip59.createSeal': sealed,
  'nip59.createWrap': [key, ...sealed], 'nip59.wrapEvent': [key, ...sealed],
  'nip59.unwrapEvent': [ecdh, hkdf, mac, chacha('decryption'), ver]
};
const legacy = {
  finishEvent: [sig], signEvent: [sig], getSignature: [sig], verifySignature: [ver],
  generatePrivateKey: [key], getEventHash: [part('hash', 'SHA-256')]
};

function forms(method, table) {
  const [first, second] = method.split('.');
  const result = [
    ['mjs', `import { ${first} } from 'nostr-tools'; ${method}(a);`],
    ['mjs', `import * as n from 'nostr-tools'; n.${method}(a);`],
    ['cjs', `const n = require('nostr-tools'); n.${method}(a);`],
    ['cjs', `const { ${first} } = require('nostr-tools'); ${method}(a);`]
  ];
  if (second) {
    result.push(['mjs', `import { ${second} } from 'nostr-tools/${first}'; ${second}(a);`],
      ['mjs', `import * as ${first} from 'nostr-tools/${first}'; ${first}.${second}(a);`],
      ['cjs', `const g = require('nostr-tools/${first}'); g.${second}(a);`],
      ['cjs', `const { ${second} } = require('nostr-tools/${first}'); ${second}(a);`],
      ['cjs', `require('nostr-tools/${first}').${second}(a);`]);
  } else if (table === current) {
    result.push(['mjs', `import { ${first} } from 'nostr-tools/pure'; ${first}(a);`],
      ['mjs', `import * as n from 'nostr-tools/pure'; n.${first}(a);`],
      ['cjs', `const n = require('nostr-tools/pure'); n.${first}(a);`],
      ['cjs', `const { ${first} } = require('nostr-tools/pure'); ${first}(a);`]);
  }
  return result;
}

function cases(table) {
  const files = {};
  const wanted = [];
  let index = 0;
  for (const [method, list] of Object.entries(table)) {
    for (const [extension, source] of forms(method, table)) {
      const file = 'f' + index++ + '.' + extension;
      files[file] = source;
      wanted.push({ file, method, list, label: source });
    }
  }
  return { files, wanted };
}

const shape = item => ({
  purpose: item.purpose, algorithm: item.algorithm, parameters: item.parameters,
  possibleAlgorithms: item.possibleAlgorithms, part: item.part, conditional: item.conditional,
  status: item.libraryVersion.status
});

const expected = (list, verified) => list.map((item, index) => ({
  purpose: item.purpose, algorithm: verified ? item.algorithm : null,
  parameters: verified ? item.parameters : undefined,
  possibleAlgorithms: verified ? undefined : [item.algorithm],
  part: list.length > 1 ? { index: index + 1, total: list.length } : undefined,
  conditional: undefined, status: verified ? 'verified' : 'unverified'
}));

async function scanned(files, locked, run) {
  await project({ ...files, 'package.json': manifest, ...locked }, async root => {
    const [full, restricted] = await both(root);
    assert.deepEqual(restricted.operations, full.operations);
    assert.deepEqual(restricted.semanticSkipped, full.semanticSkipped);
    run(full);
  });
}

async function checkTable(table, version) {
  const { files, wanted } = cases(table);
  await scanned(files, version ? { 'package-lock.json': lock(version) } : {}, full => {
    for (const { file, method, list, label } of wanted) {
      const found = full.operations.filter(item => item.file === file);
      assert.deepEqual(found.map(item => [item.library, item.method]), list.map(() => ['nostr-tools', method]), label);
      assert.deepEqual(found.map(shape), expected(list, Boolean(version)), label);
      assert.equal(full.semanticSkipped.find(item => item.file === file)?.reason,
        version ? undefined : 'crypto-library-version-unverified', label);
    }
  });
}

test('every current table row is confirmed by root and subpath in each form', async () => {
  await checkTable(current, '2.27.0');
});

test('every legacy table row is confirmed with a 1.x version', async () => {
  await checkTable(legacy, '1.17.0');
});

test('without version evidence nothing is confirmed', async () => {
  await checkTable(current);
  await checkTable(legacy);
});

const limits = {
  finalizeEvent: [['2.0.0', '2.27.0'], ['1.17.0', '2.27.1']],
  verifyEvent: [['2.0.0', '2.27.0'], ['1.17.0', '2.27.1']],
  generateSecretKey: [['2.0.0', '2.27.0'], ['1.17.0', '2.27.1']],
  getEventHash: [['1.0.0', '1.17.0', '2.0.0', '2.27.0'], ['0.24.1', '1.17.1', '2.27.1']],
  signEvent: [['1.0.0', '1.17.0'], ['0.24.1', '2.0.0']],
  verifySignature: [['1.0.0', '1.17.0'], ['0.24.1', '2.0.0']],
  generatePrivateKey: [['1.0.0', '1.17.0'], ['0.24.1', '2.0.0']],
  finishEvent: [['1.5.0', '1.17.0'], ['1.4.2', '2.0.0']],
  getSignature: [['1.11.1', '1.17.0'], ['1.10.1', '2.0.0']],
  'nip04.encrypt': [['2.0.0', '2.27.0'], ['1.17.0', '2.27.1']],
  'nip04.decrypt': [['2.0.0', '2.27.0'], ['1.17.0', '2.27.1']],
  'nip44.encrypt': [['2.6.0', '2.27.0'], ['1.17.0', '2.5.2', '2.27.1']],
  'nip44.decrypt': [['2.6.0', '2.27.0'], ['2.5.2', '2.27.1']],
  'nip44.getConversationKey': [['2.6.0', '2.27.0'], ['2.5.2', '2.27.1']],
  'nip59.createSeal': [['2.8.1', '2.27.0'], ['2.8.0', '2.27.1']],
  'nip59.createWrap': [['2.8.1', '2.27.0'], ['2.8.0', '2.27.1']],
  'nip59.wrapEvent': [['2.8.1', '2.27.0'], ['2.8.0', '2.27.1']],
  'nip59.unwrapEvent': [['2.24.3', '2.27.0'], ['2.24.2', '2.27.1']]
};

test('each function keeps its own closed interval', async () => {
  const versions = new Map();
  for (const [method, [inside, outside]] of Object.entries(limits)) {
    for (const [list, ok] of [[inside, true], [outside, false]]) {
      for (const version of list) {
        assert.equal(supportedVersion('nostr-tools', version, method), ok, method + ' ' + version);
        if (!versions.has(version)) versions.set(version, []);
        versions.get(version).push([method, ok]);
      }
    }
  }
  for (const [version, methods] of versions) {
    const files = Object.fromEntries(methods.map(([method], index) =>
      ['f' + index + '.cjs', `require('nostr-tools').${method}(a);`]));
    await scanned(files, { 'package-lock.json': lock(version) }, full => {
      methods.forEach(([method, ok], index) => {
        const file = 'f' + index + '.cjs';
        const found = full.operations.filter(item => item.file === file);
        const reason = full.semanticSkipped.find(item => item.file === file);
        if (ok) {
          assert.equal(found.length > 0 && found.every(item => item.libraryVersion.status === 'verified'), true, method + ' ' + version);
          assert.equal(reason, undefined, method + ' ' + version);
        } else {
          assert.deepEqual(found, [], method + ' ' + version);
          assert.deepEqual([reason?.reason, reason?.libraries], ['crypto-library-unsupported', ['nostr-tools']], method + ' ' + version);
        }
      });
    });
  }
});

test('a function read through /pure keeps the 2.x interval of that entry point', async () => {
  const files = {
    'pure.mjs': "import { getEventHash } from 'nostr-tools/pure'; getEventHash(a);",
    'root.mjs': "import { getEventHash } from 'nostr-tools'; getEventHash(a);",
    'both.mjs': "import * as p from 'nostr-tools/pure'; import * as n from 'nostr-tools'; p.getEventHash(a); n.getEventHash(b);"
  };
  await scanned(files, { 'package-lock.json': lock('1.17.0') }, full => {
    assert.deepEqual(full.operations.map(item => [item.file, item.method, item.libraryVersion.status]),
      [['both.mjs', 'getEventHash', 'verified'], ['root.mjs', 'getEventHash', 'verified']]);
    assert.deepEqual(full.semanticSkipped.map(item => [item.file, item.reason]).sort(),
      [['both.mjs', 'crypto-library-unsupported'], ['pure.mjs', 'crypto-library-unsupported']]);
  });
  await scanned(files, { 'package-lock.json': lock('2.0.0') }, full => {
    assert.deepEqual([full.operations.length, full.semanticSkipped], [4, []]);
  });
  const locked = { 'yarn.lock': yarnClassic([['nostr-tools@^1.17.0', '1.17.0'], ['nostr-tools@^2.0.0', '2.27.0']]) };
  await scanned({ 'pure.mjs': files['pure.mjs'] }, locked, full => {
    assert.deepEqual(full.operations.map(item => item.libraryVersion.status), ['unverified']);
  });
});

const mixed = `const n = require('nostr-tools');
n.finalizeEvent(a); n.nip44.encrypt(a); n.nip59.unwrapEvent(a);
`;

test('only the function outside its interval leaves, with the warning', async () => {
  for (const [version, methods] of [['2.5.2', ['finalizeEvent']], ['2.24.2', ['finalizeEvent', 'nip44.encrypt']]]) {
    await scanned({ 'a.cjs': mixed }, { 'package-lock.json': lock(version) }, full => {
      assert.deepEqual([...new Set(full.operations.map(item => item.method))], methods, version);
      assert.equal(full.operations.every(item => item.libraryVersion.status === 'verified'), true, version);
      assert.deepEqual(full.semanticSkipped,
        [{ file: 'a.cjs', reason: 'crypto-library-unsupported', libraries: ['nostr-tools'] }], version);
    });
  }
});

test('a mix of versions inside and outside a function interval is unverified', async () => {
  const locked = { 'yarn.lock': yarnClassic([['nostr-tools@~2.5.0', '2.5.2'], ['nostr-tools@^2.6.0', '2.6.0']]) };
  await scanned({ 'a.cjs': mixed }, locked, full => {
    const state = method => [...new Set(full.operations.filter(item => item.method === method)
      .map(item => item.libraryVersion.status))];
    assert.deepEqual(state('finalizeEvent'), ['verified']);
    assert.deepEqual(state('nip44.encrypt'), ['unverified']);
    assert.deepEqual(full.semanticSkipped,
      [{ file: 'a.cjs', reason: 'crypto-library-unsupported', libraries: ['nostr-tools'] }]);
    assert.equal(full.operations.some(item => item.method === 'nip59.unwrapEvent'), false);
  });
});

const read = (source, file = 'a.cjs') => analyzeSource(file, source);
const summary = result => [result.operations.map(item => item.method), result.unsupportedLibraries ?? []];
const extension = source => source.startsWith('import') ? 'a.mjs' : 'a.cjs';

test('unlisted functions and subpaths keep the warning', () => {
  for (const source of [
    "require('nostr-tools').getPublicKey(k);", "require('nostr-tools').validateEvent(e);",
    "require('nostr-tools').nip44.v2.encrypt(a);", "require('nostr-tools/nip44').v2.encrypt(a);",
    "import { v2 } from 'nostr-tools/nip44'; v2.encrypt(a);", "require('nostr-tools').nip59.createRumor(a);",
    "require('nostr-tools/nip59').createManyWraps(a);", "require('nostr-tools').nip06.privateKeyFromSeedWords(a);",
    "require('nostr-tools/wasm').finalizeEvent(a);", "require('nostr-tools/nip49').encrypt(a);",
    "require('nostr-tools/pure.js').finalizeEvent(a);", "require('nostr-tools/nip44.js').encrypt(a);",
    "require('nostr-tools/pure').nip44.encrypt(a);", "import { nip44 } from 'nostr-tools/pure'; nip44.encrypt(a);",
    "require('nostr-tools/pure').finishEvent(a);", "import { signEvent } from 'nostr-tools/pure'; signEvent(a);",
    "require('nostr-tools/nip04').finalizeEvent(a);", "require('nostr-tools/nip44').nip44.encrypt(a);",
    "const n = require('nostr-tools'); use(n);", "const { nip44 } = require('nostr-tools'); use(nip44);",
    "import { finalizeEvent } from 'nostr-tools'; use(finalizeEvent);"
  ]) assert.deepEqual(summary(read(source, extension(source))), [[], ['nostr-tools']], source);
});

test('nothing is invented for types, look-alikes, shadowing or comments', () => {
  for (const [file, source] of [
    ['a.ts', "import type { finalizeEvent } from 'nostr-tools/pure';"],
    ['a.cjs', "const nip44 = { encrypt() {} }; nip44.encrypt(a); const finalizeEvent = x => x; finalizeEvent(a);"],
    ['a.cjs', "const require = load; require('nostr-tools').finalizeEvent(a); require('nostr-tools/nip44').encrypt(a);"],
    ['a.cjs', "// require('nostr-tools').finalizeEvent(a)\nconst text = \"require('nostr-tools/nip44').encrypt()\";"],
    ['a.cjs', "const n = require('nostr-tools-next'); n.finalizeEvent(a);"]
  ]) assert.deepEqual(summary(read(source, file)), [[], []], source);
});

test('a write through one entry invalidates every entry in the file', () => {
  for (const source of [
    "const n = require('nostr-tools'); n.nip44.encrypt(a); require('nostr-tools/nip44').encrypt = f;",
    "require('nostr-tools/pure').finalizeEvent(a); require('nostr-tools').verifyEvent = f;",
    "require('nostr-tools').finalizeEvent(a); const p = require('nostr-tools/nip04'); p.encrypt = f;",
    "require('nostr-tools').finalizeEvent(a); const p = require('nostr-tools/nip04'); const q = p; q.encrypt = f;",
    "require('nostr-tools').finalizeEvent(a); const p = require('nostr-tools/pure'); const q = (((p))); q.verifyEvent = f;",
    "require('nostr-tools').finalizeEvent(a); const p = require('nostr-tools/pure'); let q; q = (p); q.verifyEvent = f;",
    "const { nip44 } = require('nostr-tools'); const q = (nip44); q.encrypt = f; require('nostr-tools/pure').finalizeEvent(a);",
    "import * as p from 'nostr-tools/pure'; import * as n from 'nostr-tools'; n.finalizeEvent(a); Object.assign(p, patch);",
    "import { encrypt } from 'nostr-tools/nip44'; import { finalizeEvent } from 'nostr-tools'; encrypt(a); finalizeEvent.x = f;"
  ]) assert.deepEqual(summary(read(source, extension(source))), [[], ['nostr-tools']], source);
});

test('subpath calls report the package name and the grouped method', () => {
  for (const source of [
    "import { encrypt } from 'nostr-tools/nip44'; encrypt(a);",
    "const { encrypt: seal } = require('nostr-tools/nip44'); seal(a);",
    "(await import('nostr-tools/nip44')).encrypt(a);"
  ]) {
    const result = read(source, source.startsWith('const') ? 'a.cjs' : 'a.mjs');
    assert.deepEqual(result.operations.map(item => [item.library, item.method]),
      [1, 2, 3].map(() => ['nostr-tools', 'nip44.encrypt']), source);
    assert.deepEqual(result.unsupportedLibraries ?? [], [], source);
  }
});

test('the operation limit is never passed in the middle of a wrapped event', () => {
  const source = "require('nostr-tools').nip59.wrapEvent(a, b, c);";
  for (const limit of [1, 5, 6]) {
    const result = analyzeSource('a.cjs', source, undefined, limit);
    assert.equal(result.operations.length, limit);
    assert.equal(result.status, limit < 6 ? 'operation-limit' : 'parsed');
  }
});
