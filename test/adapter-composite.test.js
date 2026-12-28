// SPDX-FileCopyrightText: 2026 Saulo Pavanello
// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { project, both, installed } from './adapter-fixtures.js';

const part = (purpose, algorithm, parameters, conditional = false) => ({ purpose, algorithm, parameters, conditional });
const otp = [part('mac', 'HMAC', { configuredHash: 'SHA-1' })];
const radiusReply = [part('hash', 'MD5'), part('mac', 'HMAC', undefined, true)];
const radiusPacket = [part('hash', 'MD5', undefined, true), part('mac', 'HMAC', undefined, true)];
const vapid = [part('signature', 'ECDSA', { curve: 'P-256', configuredHash: 'SHA-256' })];
const sealed = [part('key-agreement', 'ECDH', { curve: 'P-256' }),
  part('key-derivation', 'HKDF', { configuredHash: 'SHA-256' }),
  part('encryption', 'AES-GCM', { parameterSetIdentifier: '128' })];
const request = [...vapid, ...sealed].map(item => part(item.purpose, item.algorithm, undefined, true));
const table = {
  notp: { 'hotp.gen': otp, 'hotp.verify': otp, 'totp.gen': otp, 'totp.verify': otp },
  'password-hash': {
    generate: [part('password-hashing', 'HMAC', { configuredHash: 'SHA-1' })],
    verify: [part('password-verification', 'HMAC')]
  },
  radius: { encode_response: radiusReply, verify_response: radiusReply, encode: radiusPacket, decode: radiusPacket },
  'web-push': {
    generateVAPIDKeys: [part('key-generation', 'P-256')], getVapidHeaders: vapid, encrypt: sealed,
    sendNotification: request, generateRequestDetails: request
  }
};

const forms = [
  ['named', 'mjs', (lib, group, name) => `import { ${group} } from '${lib}'; ${name}(a);`],
  ['default', 'mjs', (lib, group, name) => `import n from '${lib}'; n.${group === name ? name : group + '.' + name.split('.')[1]}(a);`],
  ['namespace', 'mjs', (lib, group, name) => `import * as n from '${lib}'; n.${name}(a);`],
  ['require', 'cjs', (lib, group, name) => `const n = require('${lib}'); n.${name}(a);`],
  ['destructured', 'cjs', (lib, group, name) => `const { ${group} } = require('${lib}'); ${name}(a);`]
];

const versions = { notp: '2.0.3', 'password-hash': '1.2.2', radius: '1.1.4', 'web-push': '3.6.7' };
const lock = entries => installed(...Object.entries(entries));
const manifest = { name: 'fixture', version: '1.0.0', private: true };

function expected(list, verified) {
  return list.map((item, index) => ({
    purpose: item.purpose,
    algorithm: verified && !item.conditional ? item.algorithm : null,
    parameters: verified && !item.conditional ? item.parameters : undefined,
    possibleAlgorithms: verified && !item.conditional ? undefined : [item.algorithm],
    possibleAlgorithmsIncomplete: verified ? (item.conditional ? false : undefined) : true,
    part: list.length > 1 ? { index: index + 1, total: list.length } : undefined,
    conditional: item.conditional ? true : undefined,
    status: verified ? 'verified' : 'unverified'
  }));
}

const shape = operation => ({
  purpose: operation.purpose, algorithm: operation.algorithm, parameters: operation.parameters,
  possibleAlgorithms: operation.possibleAlgorithms,
  possibleAlgorithmsIncomplete: operation.possibleAlgorithmsIncomplete,
  part: operation.part, conditional: operation.conditional, status: operation.libraryVersion.status
});

function cases() {
  const files = {};
  const wanted = [];
  let index = 0;
  for (const [library, functions] of Object.entries(table)) {
    for (const [method, list] of Object.entries(functions)) {
      for (const [form, extension, source] of forms) {
        const file = 'f' + index++ + '.' + extension;
        const group = method.split('.')[0];
        files[file] = source(library, group, method);
        wanted.push({ file, library, method, list, label: library + ' ' + method + ' ' + form });
      }
    }
  }
  return { files, wanted };
}

async function check(files, locked, wanted, verified) {
  await project({ ...files, 'package.json': manifest, ...(locked ? { 'package-lock.json': locked } : {}) }, async root => {
    const [full, restricted] = await both(root);
    assert.deepEqual(restricted.operations, full.operations);
    assert.deepEqual(restricted.semanticSkipped, full.semanticSkipped);
    for (const { file, library, method, list, label } of wanted) {
      const found = full.operations.filter(item => item.file === file);
      assert.deepEqual(found.map(item => [item.library, item.method]), list.map(() => [library, method]), label);
      assert.deepEqual(found.map(shape), expected(list, verified), label);
      const reason = full.semanticSkipped.find(item => item.file === file)?.reason;
      assert.equal(reason, verified ? undefined : 'crypto-library-version-unverified', label);
    }
  });
}

test('every table row is confirmed in each form with a verified version', async () => {
  const { files, wanted } = cases();
  await check(files, lock(versions), wanted, true);
});

test('without version evidence no part is confirmed', async () => {
  const { files, wanted } = cases();
  await check(files, undefined, wanted, false);
});

test('interval limits', async () => {
  const calls = { notp: "require('notp').totp.gen(a)", 'password-hash': "require('password-hash').verify(a, b)",
    radius: "require('radius').decode(a)", 'web-push': "require('web-push').encrypt(a, b, c)" };
  const limits = [['notp', ['2.0.0', '2.0.3'], ['1.1.2', '2.0.4']],
    ['password-hash', ['1.1.3', '1.2.2'], ['1.1.2', '1.2.3']],
    ['radius', ['1.0.0', '1.1.4'], ['0.2.1', '1.1.5']],
    ['web-push', ['3.1.0', '3.6.7', '4.0.0'], ['3.0.0', '3.6.8', '4.0.1']]];
  for (const [library, inside, outside] of limits) {
    for (const version of [...inside, ...outside]) {
      await project({ 'a.cjs': calls[library], 'package.json': manifest, 'package-lock.json': lock({ [library]: version }) }, async root => {
        const [full, restricted] = await both(root);
        const label = library + ' ' + version;
        assert.deepEqual(restricted.operations, full.operations, label);
        if (inside.includes(version)) {
          assert.equal(full.operations.every(item => item.libraryVersion.status === 'verified'), true, label);
          assert.equal(full.operations.length > 0, true, label);
          assert.deepEqual(full.semanticSkipped, [], label);
        } else {
          assert.deepEqual(full.operations, [], label);
          assert.deepEqual(full.semanticSkipped.map(item => [item.reason, item.libraries]),
            [['crypto-library-unsupported', [library]]], label);
        }
      });
    }
  }
});

test('password-hash generate reads only a literal options object', async () => {
  const known = [['generate(p)', 'SHA-1'], ["generate(p, {})", 'SHA-1'],
    ["generate(p, { saltLength: 16, iterations })", 'SHA-1'], ["generate(p, { 'saltLength': n })", 'SHA-1'],
    ["generate(p, { algorithm: 'sha1' })", 'SHA-1'], ["generate(p, { algorithm: 'SHA-256' })", 'SHA-256'],
    ["generate(p, { 'algorithm': `sha384` })", 'SHA-384'], ["generate(p, { algorithm: 'Sha512', iterations: 9 })", 'SHA-512'],
    ["generate(p, { algorithm: 'MD5' })", 'MD5']];
  const unknown = ['generate()', 'generate(...args)', 'generate(p, options)', 'generate(p, undefined)',
    'generate(p, null)', 'generate(p, { ...options })', "generate(p, { algorithm: 'sha1', ...options })",
    "generate(p, { [key]: 'sha256' })", "generate(p, { ['algorithm']: 'sha256' })", 'generate(p, { algorithm })',
    'generate(p, { algorithm: name })', "generate(p, { algorithm: '' })", 'generate(p, { algorithm: undefined })',
    "generate(p, { algorithm: 'whirlpool' })", "generate(p, { algorithm: 'md-5' })",
    "generate(p, { algorithm: 'sha' + size })", "generate(p, { algorithm() { return 'sha1'; } })",
    "generate(p, { get algorithm() { return 'sha1'; } })", "generate(p, { set other(v) {} })",
    "generate(p, { algorithm: 'sha1', algorithm: 'sha256' })", "generate(p, { __proto__: base })",
    "generate(p, { algorithm: 'sha1' }, ...rest)"];
  const all = [...known, ...unknown.map(call => [call, undefined])];
  const files = Object.fromEntries(all.map(([call], index) =>
    ['f' + index + '.cjs', `const h = require('password-hash'); h.${call};`]));
  await project({ ...files, 'package.json': manifest, 'package-lock.json': lock(versions) }, async root => {
    const [full, restricted] = await both(root);
    assert.deepEqual(restricted.operations, full.operations);
    all.forEach(([call, hash], index) => {
      const [operation, ...rest] = full.operations.filter(item => item.file === 'f' + index + '.cjs');
      assert.deepEqual(rest, [], call);
      assert.equal(operation.algorithm, 'HMAC', call);
      assert.deepEqual(operation.parameters, hash ? { configuredHash: hash } : undefined, call);
    });
    assert.deepEqual(full.semanticSkipped, []);
  });
});

const read = (source, file = 'a.cjs') => analyzeSource(file, source);
const methods = result => result.operations.map(operation => operation.method);
const warned = result => result.unsupportedLibraries ?? [];

test('two-level functions accept the closed group forms', () => {
  for (const [file, source] of [
    ['a.cjs', "const notp = require('notp'); notp.totp.verify(a, b);"],
    ['a.cjs', "require('notp').totp.verify(a, b);"],
    ['a.cjs', "require('notp')['totp']['verify'](a, b);"],
    ['a.mjs', "import { totp } from 'notp'; totp.verify(a, b);"],
    ['a.mjs', "import { totp as t } from 'notp'; t.verify(a, b);"],
    ['a.cjs', "const { totp } = require('notp'); totp.verify(a, b);"],
    ['a.cjs', "const { totp: t } = require('notp'); t.verify(a, b);"],
    ['a.cjs', "const totp = require('notp').totp; totp.verify(a, b);"],
    ['a.mjs', "const totp = (await import('notp')).totp; totp.verify(a, b);"],
    ['a.mjs', "import * as n from 'notp'; n.totp.verify(a, b);"],
    ['a.mjs', "import n from 'notp'; n.totp.verify(a, b);"],
    ['a.mjs', "(await import('notp')).totp.verify(a, b);"]
  ]) {
    const result = read(source, file);
    assert.deepEqual([methods(result), warned(result)], [['totp.verify'], []], source);
  }
});

test('anything else on two levels keeps the warning', () => {
  const head = "const notp = require('notp'); notp.hotp.gen(k); ";
  for (const rest of ['const t = notp.totp;', 'use(notp.totp);', 'notp.totp[name](1);', 'notp[group].verify(1);',
    'notp.totp.other();', 'notp.totp.verify.call(1);', 'notp.totp?.verify(1);', 'notp.totp.verify?.(1);',
    'const v = notp.totp.verify;', 'use(notp.totp.verify);', 'notp.totp();', 'const { totp: { verify } } = notp;']) {
    const result = read(head + rest);
    assert.deepEqual(warned(result), ['notp'], rest);
    assert.deepEqual(methods(result), ['hotp.gen'], rest);
  }
  for (const source of ["var t = require('notp').totp; t.verify(a);", "let t = require('notp').totp; t.verify(a);",
    "const t = require('notp').other; t.verify(a);", "const { totp: { verify } } = require('notp'); verify(a);",
    "const t = require('notp').totp; use(t);", "const t = require('notp').totp;",
    "const { totp } = require('notp'); totp(a);"]) {
    assert.deepEqual([methods(read(source)), warned(read(source))], [[], ['notp']], source);
  }
});

test('a dotted name is not a two-level function', () => {
  for (const [file, source] of [['a.cjs', "require('notp')['totp.verify'](a);"],
    ['a.mjs', "import { 'totp.verify' as verify } from 'notp'; verify(a);"]]) {
    assert.deepEqual([methods(read(source, file)), warned(read(source, file))], [[], ['notp']], source);
  }
});

test('a write at any level drops the library in the file', () => {
  for (const source of [
    "const notp = require('notp'); notp.totp.gen(k); notp.totp.verify = f;",
    "const notp = require('notp'); notp.totp.gen(k); notp.totp = f;",
    "const notp = require('notp'); notp.hotp.gen(k); Object.assign(notp.totp, patch);",
    "import { totp } from 'notp'; totp.gen(k); totp.verify = f;",
    "const { totp } = require('notp'); totp.gen(k); totp.verify = f;",
    "const totp = require('notp').totp; totp.gen(k); totp.verify = f;",
    "require('notp').hotp.gen(k); require('notp').totp.verify = f;"
  ]) {
    const file = source.startsWith('import') ? 'a.mjs' : 'a.cjs';
    assert.deepEqual([methods(read(source, file)), warned(read(source, file))], [[], ['notp']], source);
  }
});

test('nothing is invented for similar names, shadowing, types, comments or unknown functions', () => {
  for (const source of ["const radius = { encode() {} }; radius.encode(a);",
    "const require = load; require('radius').encode(a);", "const style = { borderRadius: 4 };",
    "// require('radius').encode(a)\nconst text = \"require('web-push').encrypt()\";",
    "const webpush = require('web-push-next'); webpush.sendNotification(a);"]) {
    assert.deepEqual(methods(read(source)), [], source);
    assert.deepEqual(warned(read(source)), [], source);
  }
  assert.deepEqual(warned(read("import type n from 'notp';", 'a.ts')), []);
  for (const [library, source] of [['radius', "const r = require('radius'); r.decode_all(a);"],
    ['radius', "const r = require('radius'); use(r);"], ['web-push', "const w = require('web-push'); w.other(a);"],
    ['password-hash', "const h = require('password-hash'); h.other(a);"], ['notp', "const n = require('notp'); n.other(a);"]]) {
    assert.deepEqual([methods(read(source)), warned(read(source))], [[], [library]], source);
  }
});

test('auxiliary functions and values are silent, writes to values are not', () => {
  const quiet = {
    'password-hash': ['isHashed(a)'], 'web-push': ['setVapidDetails(a, b, c)', 'setGCMAPIKey(a)'],
    radius: ['decode_without_secret(a)', 'add_dictionary(a)', 'load_dictionaries()', 'load_dictionary(a)',
      'unload_dictionaries()', 'attr_name_to_id(a)', 'attr_id_to_name(a)', 'vendor_name_to_id(a)']
  };
  for (const [library, calls] of Object.entries(quiet)) {
    for (const call of calls) {
      const result = read(`const n = require('${library}'); n.${call};`);
      assert.deepEqual([methods(result), warned(result)], [[], []], library + ' ' + call);
    }
  }
  for (const source of [
    "const w = require('web-push'); if (err instanceof w.WebPushError) f(err);",
    "const w = require('web-push'); w.supportedContentEncodings.AES_GCM;",
    "import { WebPushError } from 'web-push'; err instanceof WebPushError;",
    "const { WebPushError } = require('web-push'); err instanceof WebPushError;",
    "const r = require('radius'); err instanceof r.InvalidSecretError;",
    "import { InvalidSecretError } from 'radius'; err instanceof InvalidSecretError;"
  ]) {
    const file = source.startsWith('import') ? 'a.mjs' : 'a.cjs';
    assert.deepEqual([methods(read(source, file)), warned(read(source, file))], [[], []], source);
  }
  for (const source of ["const w = require('web-push'); w.encrypt(a); w.WebPushError = x;",
    "const w = require('web-push'); w.encrypt(a); w.supportedContentEncodings.x = 1;",
    "import { WebPushError, encrypt } from 'web-push'; encrypt(a); WebPushError.prototype.x = 1;",
    "const r = require('radius'); r.encode(a); r.InvalidSecretError = x;",
    "const E = require('web-push').WebPushError; E.prototype.x = 1; require('web-push').encrypt(a);"]) {
    const file = source.startsWith('import') ? 'a.mjs' : 'a.cjs';
    const result = read(source, file);
    assert.deepEqual(methods(result), [], source);
    assert.equal(warned(result).length, 1, source);
  }
  for (const source of ["const w = require('web-push'); new w.WebPushError(a);",
    "const w = require('web-push'); w.WebPushError(a);",
    "const { WebPushError } = require('web-push'); new WebPushError(a);"]) {
    assert.deepEqual(warned(read(source)), ['web-push'], source);
  }
});

test('the operation limit is never passed in the middle of a call', () => {
  const source = "require('web-push').sendNotification(a, b);";
  for (const limit of [1, 3, 4]) {
    const result = analyzeSource('a.cjs', source, undefined, limit);
    assert.equal(result.operations.length, limit);
    assert.equal(result.status, limit < 4 ? 'operation-limit' : 'parsed');
  }
});
