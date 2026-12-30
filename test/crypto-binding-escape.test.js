import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { scan } from '../packages/scanner/index.js';

const fixtures = new URL('../reviews/claude-opus-fase1-r3-evidence/fixtures/esc/', import.meta.url);
const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const policyPath = fileURLToPath(new URL('../policies/example.json', import.meta.url));

test('a replaced global crypto function is an escape and its call is never lost silently', async () => {
  const digest = "crypto.subtle.digest('SHA-256', b);", random = 'crypto.getRandomValues(b);';
  const replaced = [
    ['crypto.subtle.digest = r; ' + digest, 1], ['crypto.subtle = r; ' + digest, 1], ['globalThis.crypto = r; ' + digest, 1],
    ['window.crypto.subtle.digest = r; ' + digest, 1], ['crypto.getRandomValues = r; ' + random, 0],
    ["crypto['getRandomValues'] = r; " + random, 0], ['globalThis.crypto.getRandomValues = r; ' + random, 0],
    ["Object.defineProperty(crypto, 'getRandomValues', { value: r }); " + random, 0]
  ];
  const normal = [
    [digest + random, 1, 1], ['globalThis.foo = 1; globalThis.' + digest + 'globalThis.' + random, 1, 1],
    ['window.foo = 1; window.' + digest + 'window.' + random, 1, 1]
  ];
  const local = [
    'const crypto = make(); crypto.subtle.digest = r; ' + digest, 'function f(crypto) { crypto.subtle.digest = r; ' + digest + ' }',
    'var crypto = crypto || {}; crypto.subtle = r; ' + digest, 'function crypto() {} crypto.subtle = r; ' + digest,
    'class crypto {} crypto.subtle = r; ' + digest, "import crypto from './own.js'; crypto.subtle = r; " + digest,
    'try {} catch (crypto) { crypto.subtle = r; ' + digest + ' }'
  ];
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-global-write-'));
  try {
    await writeFile(join(root, 'package.json'), '{}');
    const cases = [...replaced.map(([source, count]) => [source, count, undefined, 'crypto-binding-escape']), ...normal,
      ...local.map(source => [source, 0, 0])].flatMap(([source, ...expected]) =>
      [[source, ...expected], ['export {}; ' + source, ...expected]]);
    await Promise.all(cases.map(([source], index) => writeFile(join(root, 'f' + index + '.js'), source)));
    const report = await scan(root);
    cases.forEach(([source, count, auxiliaries, reason], index) => {
      const own = list => list.filter(item => item.file === 'f' + index + '.js');
      assert.equal(own(report.operations).length, count, source);
      assert.deepEqual(own(report.semanticSkipped).map(item => item.reason), reason ? [reason] : [], source);
      if (auxiliaries !== undefined) assert.equal(own(report.auxiliaryOperations).length, auxiliaries, source);
    });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('an ambient declaration of crypto describes the global handle, not a local value', async () => {
  const digest = "crypto.subtle.digest('SHA-256', b);", escape = 'crypto-binding-escape';
  const cases = [
    ...['const', 'let', 'var'].map(kind => ['declare ' + kind + ' crypto: any; ' + digest, 1]),
    ['export {}; declare global { var crypto: any } ' + digest, 1],
    ['declare const window: any; window.' + digest, 1],
    ['declare const crypto: any; crypto.subtle.digest = r; ' + digest, 1, escape],
    ['declare const crypto: any; use(crypto);', 0, escape],
    ['declare const crypto: any;', 0],
    ['const crypto = make(); ' + digest, 0],
    ['declare const crypto: any; function f(crypto: any) { ' + digest + ' }', 0],
    ["declare module 'own' { const crypto: any } import { crypto } from 'own'; " + digest, 0],
    ['declare namespace own { const crypto: any } own.' + digest, 0]
  ];
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-ambient-'));
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await Promise.all(cases.map(([source], index) => writeFile(join(root, 'f' + index + '.ts'), source)));
    const report = await scan(root);
    cases.forEach(([source, count, reason], index) => {
      const own = list => list.filter(item => item.file === 'f' + index + '.ts');
      assert.equal(own(report.operations).length, count, source);
      assert.deepEqual(own(report.semanticSkipped).map(item => item.reason), reason ? [reason] : [], source);
    });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('an ambient declaration of require loads libraries like the Node.js require', async () => {
  const hash = "const c = require('crypto'); c.createHash('sha256');", any = 'declare const require: any; ';
  const escape = 'crypto-binding-escape', unresolved = 'crypto-acquisition-unresolved';
  const jwt = "const j = require('jsonwebtoken'); j.sign(a, k, { algorithm: 'HS256' });";
  const bcrypt = "const b = require('bcryptjs'); b.hash(p, 10);", version = 'crypto-library-version-unverified';
  const cases = [
    ...['const', 'let', 'var'].map(kind => ['declare ' + kind + ' require: any; ' + hash, 1]),
    ['declare function require(name: string): any; ' + hash, 1],
    ['export {}; declare global { var require: any } ' + hash, 1],
    ['export {}; declare global { function require(name: string): any } ' + hash, 1],
    [any + "const { createHash } = require('crypto'); createHash('sha256');", 1],
    [any + "require('crypto').createHash('sha256');", 1],
    [any + "const c = require('crypto'); c.createHash = r; c.createHash('sha256');", 1, escape],
    [any + 'require(name);', 0, unresolved],
    [jwt, 1], [any + jwt, 1], [bcrypt, 1, version], [any + bcrypt, 1, version],
    ['const require = make(); ' + hash, 0],
    ['function require(name: string): any { return name } ' + hash, 0],
    ['function require(name: string): any; function require(name: any) { return name } ' + hash, 0],
    ['function f(require: any) { ' + hash + ' }', 0],
    ["import require from './own.js'; " + hash, 0],
    ["declare module 'own' { const require: any } import { require } from 'own'; " + hash, 0],
    ["import { createRequire } from 'node:module'; const require = createRequire(import.meta.url); " + hash, 0, unresolved]
  ];
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-ambient-require-'));
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await Promise.all(cases.map(([source], index) => writeFile(join(root, 'f' + index + '.ts'), source)));
    const report = await scan(root);
    cases.forEach(([source, count, reason], index) => {
      const own = list => list.filter(item => item.file === 'f' + index + '.ts');
      assert.equal(own(report.operations).length, count, source);
      assert.deepEqual(own(report.semanticSkipped).map(item => item.reason), reason ? [reason] : [], source);
    });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('a replaced require is an unresolved acquisition, while writes to its properties are not', async () => {
  const hash = "const c = require('crypto'); c.createHash('sha256');", unresolved = 'crypto-acquisition-unresolved';
  const cases = [
    ...['require = r; require.resolve = q; ', 'require = r; ', "require = require('esm')(module); ", 'require ||= r; ',
      '[require] = [r]; ', '({ require } = r); ', '({ a: require } = r); '].map(write => [write + hash, 1, unresolved]),
    ["require = r; const j = require('jsonwebtoken'); j.sign(a, k, { algorithm: 'HS256' });", 1, unresolved],
    ...['', 'require.resolve = q; ', "require.extensions['.x'] = q; ", 'delete require.cache[x]; ', "if (typeof require === 'undefined') x(); ",
      'x = { require: 1 }; o.require = r; ', 'const { require: q } = o; '].map(use => [use + hash, 1]),
    ...['var require = r; ', 'let require = a; require = r; '].map(local => [local + hash, 0]),
    ['function f(require) { require = r; ' + hash + ' }', 0]
  ];
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-replaced-require-'));
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await Promise.all(cases.map(([source], index) => writeFile(join(root, 'f' + index + '.cjs'), source)));
    const report = await scan(root);
    cases.forEach(([source, count, reason], index) => {
      const own = list => list.filter(item => item.file === 'f' + index + '.cjs');
      assert.equal(own(report.operations).length, count, source);
      assert.deepEqual(own(report.semanticSkipped).map(item => item.reason), reason ? [reason] : [], source);
    });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('R3-01 original escape fixtures remain inconclusive or definitively blocked when recovered', async t => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-escape-'));
  try {
    await writeFile(join(root, 'package.json'), '{"name":"escape-fixture","version":"1.0.0","private":true}');
    for (let i = 1; i <= 11; i++) {
      await t.test('e' + i, async () => {
        const source = await readFile(new URL('e' + i + '/a.mjs', fixtures), 'utf8');
        await writeFile(join(root, 'source.mjs'), source);
        const run = spawnSync(process.execPath, [cli, 'check', root, '--policy', policyPath, '--strict'], {
          encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024
        });
        assert.ifError(run.error);
        const recoveredDigest = i === 1 || i === 4;
        assert.equal(run.status, recoveredDigest ? 1 : 2, run.stderr || run.stdout);
        const report = JSON.parse(run.stdout);
        assert.equal(report.check.outcome, recoveredDigest ? 'blocked' : 'inconclusive');
        const escaped = report.semanticSkipped.some(item => item.reason === 'crypto-binding-escape');
        assert.equal(escaped, i !== 10);
        if (i <= 9 && !recoveredDigest) assert.deepEqual(report.operations, []);
        if (recoveredDigest) {
          assert.deepEqual(report.operations.map(item => [item.library, item.method, item.algorithm]),
            [['webcrypto', 'digest', 'SHA-1']]);
          assert.equal(report.check.incomplete, true);
          assert.equal(report.blockedOperations.length, 1);
        }
        if (i === 10) assert.equal(report.operations[0].algorithm, null);
      });
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('R3-01 retains safe aliases, feature probes, constants and shadowing', () => {
  for (const source of [
    "import * as c from 'node:crypto'; const alias = c; alias.createHash('sha256');",
    "import { createHash as hash } from 'node:crypto'; hash('sha256');",
    "import * as c from 'node:crypto'; if (typeof c.encapsulate === 'function') c.getHashes(); const x = c.constants.RSA_NO_PADDING;",
    "import * as c from 'node:crypto'; function local(c) { return wrap(c); } c.createHash('sha256');",
    "const crypto = {subtle: {}}; wrap(crypto);",
    "import type { KeyObject } from 'node:crypto'; let key: KeyObject;"
  ]) {
    const report = analyzeSource('fixture.ts', source);
    assert.equal(report.status, 'parsed', source);
    assert.equal(report.escapedCryptoBinding, undefined, source);
  }
});

test('R3-01 retains resolved operations in mixed files and marks the Web Crypto bridge', async () => {
  const source = "import * as c from 'node:crypto'; c.createHash('md5'); consume(c);";
  const result = analyzeSource('fixture.mjs', source);
  assert.equal(result.escapedCryptoBinding, true);
  assert.deepEqual(result.operations.map(item => item.algorithm), ['MD5']);
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-escape-bridge-'));
  try {
    const bridge = await readFile(new URL('../packages/bridge/webcrypto.js', import.meta.url), 'utf8');
    await writeFile(join(root, 'webcrypto.js'), bridge);
    const report = await scan(root);
    assert.deepEqual(report.semanticSkipped, [{ file: 'webcrypto.js', reason: 'crypto-binding-escape' }]);
    assert.deepEqual(report.operations.filter(item => item.method === 'exportKey')
      .map(item => [item.purpose, item.algorithm, item.line, item.column]), [['key-export', null, 44, 46]]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('R3-01 gate preserves definite policy blocks and escaped coverage in both modes', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-escape-gate-'));
  try {
    await writeFile(join(root, 'package.json'), '{"name":"escape-gate","version":"1.0.0","private":true}');
    for (const [source, status, outcome] of [
      ["import * as c from 'node:crypto'; consume(c);", 2, 'inconclusive'],
      ["import * as c from 'node:crypto'; c.createHash('md5'); consume(c);", 1, 'blocked']
    ]) {
      await writeFile(join(root, 'source.mjs'), source);
      for (const mode of ['strict', 'investigative']) {
        const run = spawnSync(process.execPath, [cli, 'check', root, '--policy', policyPath, '--' + mode], {
          encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024
        });
        assert.ifError(run.error);
        assert.equal(run.status, status, run.stderr || run.stdout);
        const report = JSON.parse(run.stdout);
        assert.equal(report.check.mode, mode);
        assert.equal(report.check.outcome, outcome);
        assert.equal(report.check.incomplete, true);
        assert.ok(report.semanticSkipped.some(item => item.reason === 'crypto-binding-escape'));
        assert.deepEqual(report.operations.map(item => item.algorithm), status === 1 ? ['MD5'] : []);
      }
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('R3-02 closed optional Web Crypto alias recovers original key generation evidence', async () => {
  const source = await readFile(new URL('../wcr-oc/a.mjs', fixtures), 'utf8');
  const report = analyzeSource('fixture.mjs', source);
  assert.equal(report.status, 'parsed');
  assert.equal(report.escapedCryptoBinding, true);
  assert.deepEqual(report.operations.map(item => [item.library, item.method, item.algorithm, item.purpose]),
    [['webcrypto', 'generateKey', 'P-256', 'key-generation']]);
  const unknown = analyzeSource('fixture.mjs',
    "const s = globalThis.crypto?.subtle; await s.digest(algorithm, data);");
  assert.deepEqual(unknown.operations.map(item => [item.method, item.algorithm]), [['digest', null]]);
  assert.equal(unknown.escapedCryptoBinding, true);
});

test('R3-02 optional alias refuses mutable, escaped and shadowed receivers', () => {
  for (const source of [
    "let s = globalThis.crypto?.subtle; s.digest('SHA-256', data);",
    "const s = globalThis.crypto?.subtle; consume(s); s.digest('SHA-256', data);",
    "const s = globalThis.crypto?.subtle; s.digest = replacement; s.digest('SHA-256', data);",
    "function f(globalThis) { const s = globalThis.crypto?.subtle; s.digest('SHA-256', data); }",
    "const crypto = { subtle: fake }; const s = crypto?.subtle; s.digest('SHA-256', data);"
  ]) {
    const report = analyzeSource('fixture.mjs', source);
    assert.equal(report.status, 'parsed', source);
    assert.deepEqual(report.operations, [], source);
  }
});

test('R3-02 closed local parameter receiver recovers original Web Crypto generation', async () => {
  const source = await readFile(new URL('../wcr-param/a.mjs', fixtures), 'utf8');
  const report = analyzeSource('fixture.mjs', source);
  assert.equal(report.status, 'parsed');
  assert.equal(report.escapedCryptoBinding, true);
  assert.deepEqual(report.operations.map(item => [item.library, item.method, item.algorithm, item.purpose]),
    [['webcrypto', 'generateKey', 'P-256', 'key-generation']]);
  const unknown = analyzeSource('fixture.mjs',
    "async function make(s, algorithm) { return s.digest(algorithm, data); } await make(globalThis.crypto.subtle, dynamic);");
  assert.deepEqual(unknown.operations.map(item => [item.method, item.algorithm]), [['digest', null]]);
  assert.equal(unknown.escapedCryptoBinding, true);
});

test('R3-02 parameter receiver rejects open functions and ambiguous provenance', () => {
  for (const source of [
    "export async function f(s) { return s.digest('SHA-256', data); } await f(globalThis.crypto.subtle);",
    "async function f(s) { return s.digest('SHA-256', data); } await f(globalThis.crypto.subtle); await f(fake);",
    "async function f(s) { return s.digest('SHA-256', data); } const g = f; await f(globalThis.crypto.subtle);",
    "async function f(s) { s = fake; return s.digest('SHA-256', data); } await f(globalThis.crypto.subtle);",
    "async function f(s = fake) { return s.digest('SHA-256', data); } await f(globalThis.crypto.subtle);",
    "async function f(s) { return s.digest('SHA-256', data); } await f(fake.subtle);",
    "const globalThis = fake; async function f(s) { return s.digest('SHA-256', data); } await f(globalThis.crypto.subtle);",
    "async function f(s) { return s.digest('SHA-256', data); } async function g() { await f(globalThis.crypto.subtle); }",
    "async function f(s) { return s.digest('SHA-256', data); } await f(...args);",
    "async function f(s) { return s.digest('SHA-256', data); } eval(code); await f(globalThis.crypto.subtle);"
  ]) {
    const report = analyzeSource('fixture.mjs', source);
    assert.equal(report.status, 'parsed', source);
    assert.deepEqual(report.operations, [], source);
  }
});

test('R3-02 synthetic globalThis symbol never overrides a local declaration', () => {
  for (const prefix of [
    "const globalThis = fake;",
    "const { globalThis } = fake;",
    "const { value: globalThis } = fake;",
    "export {}; const globalThis = fake;",
    "import globalThis from 'fake';",
    "function scope(globalThis) {}"
  ]) {
    for (const tail of [
      "globalThis.crypto.subtle.digest('SHA-256', data);",
      "const s = globalThis.crypto?.subtle; s.digest('SHA-256', data);",
      "async function f(s) { return s.digest('SHA-256', data); } await f(globalThis.crypto.subtle);"
    ]) {
      const source = prefix + tail;
      const report = analyzeSource('fixture.mjs', source);
      assert.equal(report.status, 'parsed', source);
      assert.deepEqual(report.operations, [], source);
    }
  }
  const native = analyzeSource('fixture.mjs', "globalThis.crypto.subtle.digest('SHA-256', data);");
  assert.deepEqual(native.operations.map(item => [item.library, item.method, item.algorithm]),
    [['webcrypto', 'digest', 'SHA-256']]);
});

test('R3-02 Bridge Web Crypto self-inventory recovers native operation sites without inventing algorithms', async () => {
  const source = await readFile(new URL('../packages/bridge/webcrypto.js', import.meta.url), 'utf8');
  const result = analyzeSource('packages/bridge/webcrypto.js', source);
  assert.equal(result.status, 'parsed');
  assert.equal(result.escapedCryptoBinding, true);
  assert.deepEqual(result.operations.map(item => [item.library, item.method, item.purpose, item.algorithm]), [
    ['webcrypto', 'exportKey', 'key-export', null],
    ['webcrypto', 'generateKey', 'key-generation', null],
    ['webcrypto', 'importKey', 'key-import', null],
    ['webcrypto', 'sign', 'signature', null],
    ['webcrypto', 'verify', 'verification', null]
  ]);
  const original = await readFile(new URL('../wc2/a.mjs', fixtures), 'utf8');
  const wc2 = analyzeSource('fixture.mjs', original);
  assert.deepEqual(wc2.operations.map(item => [item.library, item.method]),
    [['webcrypto', 'generateKey'], ['webcrypto', 'sign']]);
  assert.equal(wc2.operations[0].algorithm, 'P-256');
  assert.ok([null, 'P-256'].includes(wc2.operations[1].algorithm));
});

test('R3-02 bounded receiver graph requires all origins and uses to be closed', () => {
  const valid = "function make(s) { return { run() { return s.digest('SHA-256', data); } }; } " +
    "function probe(s) { if (!s) return; return make(s); } " +
    "export function first() { const s = globalThis.crypto?.subtle; return make(s); } " +
    "export function second() { const s = globalThis.crypto?.subtle; return probe(s); }";
  const result = analyzeSource('fixture.mjs', valid);
  assert.equal(result.escapedCryptoBinding, true);
  assert.deepEqual(result.operations.map(item => [item.library, item.method, item.algorithm]),
    [['webcrypto', 'digest', 'SHA-256']]);
  for (const source of [
    valid + 'make(fake);',
    valid.replace('return make(s); } export function second', 'consume(s); return make(s); } export function second'),
    valid.replace('return s.digest', 's.digest = fake; return s.digest'),
    valid.replace('function make(s)', 'export function make(s)'),
    valid.replace('function probe(s)', 'function probe(s = fake)'),
    valid + 'const alias = make;',
    valid.replace('return { run()', 'probe(s); return { run()'),
    valid.replace('globalThis.crypto?.subtle', 'fake.subtle'),
    valid.replace('return s.digest', 'return consume(s), s.digest'),
    'const globalThis = fake; ' + valid
  ]) {
    const rejected = analyzeSource('fixture.mjs', source);
    assert.equal(rejected.status, 'parsed', source);
    assert.deepEqual(rejected.operations, [], source);
  }
});

test('pilot KeyObject type checks do not mark safe CommonJS destructuring as escape', () => {
  const prefix = "const {KeyObject, createPrivateKey, createSecretKey} = require('crypto');";
  const source = prefix + " if (!(key instanceof KeyObject)) { key = createPrivateKey(key); } createSecretKey(key);";
  const result = analyzeSource('fixture.js', source);
  assert.equal(result.escapedCryptoBinding, undefined);
  assert.deepEqual(result.operations.map(o => o.method), ['createPrivateKey', 'createSecretKey']);
  assert.equal(analyzeSource('fixture.js', source + ' consume(KeyObject);').escapedCryptoBinding, true);
  assert.equal(analyzeSource('fixture.js', source + ' consume(createPrivateKey);').escapedCryptoBinding, true);
});

test('CommonJS var crypto bindings resolve like const when provably unchanged', () => {
  const recovered = [
    ["var crypto = require('crypto');\ncrypto.createHash('md5');", ['MD5'], 2],
    ["var crypto = require('node:crypto');\nexports.f = function (v) { return crypto\n  .createHash('sha256').update(v).digest('hex'); };", ['SHA-256'], 2],
    ["var fs = require('fs'), crypto = require('crypto');\ncrypto.createHash('md5');", ['MD5'], 2],
    ["function f() {\nvar crypto = require('crypto'); return crypto.createHash('md5'); }", ['MD5'], 2],
    ["var crypto = require('crypto');\nif (typeof x === 'string') crypto['createHash']('md5'); crypto.timingSafeEqual(a, b);", ['MD5'], 2],
    ["var crypto = require('crypto');\nfunction local(crypto) { crypto = fake; return wrap(crypto); } crypto.createHash('md5');", ['MD5'], 2],
    ["var crypto = require('crypto');\nvar other = { crypto: 1 }; other.crypto = 2; crypto.createHash('md5');", ['MD5'], 2]
  ];
  for (const file of ['fixture.js', 'fixture.cjs', 'fixture.ts']) for (const [source, algorithms, line] of recovered) {
    const report = analyzeSource(file, source);
    assert.equal(report.status, 'parsed', source);
    assert.deepEqual(report.operations.map(item => item.algorithm), algorithms, file + ': ' + source);
    assert.equal(report.operations[0].line, line, source);
    assert.equal(report.escapedCryptoBinding, undefined, file + ': ' + source);
    const constant = analyzeSource(file, source.replace(/var (?=crypto|fs)/, 'const '));
    assert.deepEqual(report.operations.map(item => [item.method, item.algorithm, item.line]),
      constant.operations.map(item => [item.method, item.algorithm, item.line]), source);
  }
});

test('CommonJS var crypto bindings that may change stay unresolved and incomplete', () => {
  const use = " crypto.createHash('md5');";
  const base = "var crypto = require('crypto');";
  const refused = {
    reassignment: [
      base + ' crypto = fake;' + use, base + use + ' crypto = fake;', base + ' function set() { crypto = fake; }' + use,
      base + ' crypto ||= fake;' + use, base + ' crypto++;' + use, base + ' ({ crypto } = fake);' + use,
      base + ' [crypto] = fake;' + use, base + ' ({ a: crypto = 1 } = fake);' + use,
      base + ' for (crypto of fakes) {}' + use, base + ' for (crypto in fakes) {}' + use
    ],
    redeclaration: [
      base + ' var crypto = fake;' + use, base + " var crypto = require('./fake');" + use, base + ' var crypto;' + use,
      'var crypto;' + base + use, base + ' if (x) { var crypto = fake; }' + use, base + ' for (var crypto of fakes) {}' + use,
      base + ' var { crypto } = fake;' + use, 'function crypto() {}' + base + use, base + use + ' function crypto() {}',
      base + ' { function crypto() {} }' + use, 'function f(crypto) { ' + base + use + ' }',
      'function f({ crypto }) { ' + base + use + ' }'
    ],
    beforeAssignment: [
      use + base, 'function f() {' + use + ' } ' + base, "var x = crypto.createHash('md5'), crypto = require('crypto');"
    ],
    exposure: [
      base + ' consume(crypto);' + use, base + ' module.exports = crypto;' + use, base + ' module.exports = { crypto };' + use,
      base + ' const alias = crypto;' + use, base + ' crypto.createHash = fake;' + use, base + ' delete crypto.createHash;' + use,
      base + ' [crypto.createHash] = fakes;' + use, base + ' ({ a: crypto.createHash } = fake);' + use,
      base + ' eval(code);' + use
    ],
    placement: [
      'if (x) { ' + base + ' }' + use, 'try { ' + base + ' } catch (e) {}' + use,
      'try {} catch (crypto) { ' + base + use + ' }', "var crypto = x || require('crypto');" + use, "let crypto = require('crypto');" + use
    ]
  };
  for (const [reason, sources] of Object.entries(refused)) for (const source of sources) {
    for (const file of ['fixture.js', 'fixture.cjs', 'fixture.ts']) {
      const report = analyzeSource(file, source);
      assert.equal(report.status, 'parsed', source);
      assert.deepEqual(report.operations, [], reason + ' ' + file + ': ' + source);
      assert.equal(report.escapedCryptoBinding, true, reason + ' ' + file + ': ' + source);
    }
  }
  const sloppy = analyzeSource('fixture.cjs', base + ' with (fake) {' + use + ' }');
  assert.deepEqual(sloppy.operations, []);
  assert.equal(sloppy.escapedCryptoBinding, true);
  const page = analyzeSource('page.html', base + use);
  assert.deepEqual(page.operations, []);
  assert.equal(page.escapedCryptoBinding, true);
});

test('CommonJS var crypto keeps member escapes incomplete without dropping proven calls', () => {
  const source = "var crypto = require('crypto'); consume(crypto.createHash); crypto.createHash('md5');";
  const report = analyzeSource('fixture.js', source);
  assert.deepEqual(report.operations.map(item => item.algorithm), ['MD5']);
  assert.equal(report.escapedCryptoBinding, true);
});

test('CommonJS var crypto scan reports the operation and strict checks can block it', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-var-'));
  try {
    await writeFile(join(root, 'package.json'), '{"name":"var-fixture","version":"1.0.0","private":true}');
    for (const [tail, status, outcome] of [["", 1, 'blocked'], [' crypto = fake;', 2, 'inconclusive']]) {
      await writeFile(join(root, 'index.js'), "var crypto = require('crypto');\nexports.f = v => crypto.createHash('md5');" + tail);
      const run = spawnSync(process.execPath, [cli, 'check', root, '--policy', policyPath, '--strict'], {
        encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024
      });
      assert.ifError(run.error);
      assert.equal(run.status, status, run.stderr || run.stdout);
      const report = JSON.parse(run.stdout);
      assert.equal(report.check.outcome, outcome);
      assert.deepEqual(report.semanticSkipped, tail ? [{ file: 'index.js', reason: 'crypto-binding-escape' }] : []);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

const varLibraries = [
  { module: 'jsonwebtoken', name: 'jwt', call: "jwt.sign(p, k, { algorithm: 'RS256' });", member: 'sign',
    operations: [['jsonwebtoken', 'sign', 'RSA']] },
  { module: 'jose', name: 'jose', call: "jose.jwtVerify(t, k, { algorithms: ['ES256'] });", member: 'jwtVerify',
    operations: [['jose', 'jwtVerify', 'P-256']] },
  { module: 'crypto-js', name: 'CryptoJS', call: 'CryptoJS.SHA256(x);', member: 'SHA256',
    operations: [['crypto-js', 'SHA256', 'SHA-256']] },
  { module: 'node-forge', name: 'forge', call: 'forge.pki.rsa.generateKeyPair(2048);', member: 'pki',
    operations: [['node-forge', 'pki.rsa.generateKeyPair', 'RSA']] }
];
const summary = report => report.operations.map(item => [item.library, item.method, item.algorithm]);

test('unchanged CommonJS var library bindings resolve like const', () => {
  for (const { module, name, call, operations } of varLibraries) {
    for (const source of [
      `var ${name} = require('${module}');\n${call}`,
      `var fs = require('fs'), ${name} = require('${module}');\n${call}`,
      `function f() {\nvar ${name} = require('${module}'); ${call} }`
    ]) {
      for (const file of ['fixture.js', 'fixture.cjs', 'fixture.ts']) {
        const report = analyzeSource(file, source);
        assert.equal(report.status, 'parsed', source);
        assert.deepEqual(summary(report), operations, file + ': ' + source);
        assert.equal(report.escapedCryptoBinding, undefined, file + ': ' + source);
        const constant = analyzeSource(file, source.replace(/var (?=\S+ = require)/, 'const '));
        assert.deepEqual(report.operations.map(item => [item.method, item.algorithm, item.line]),
          constant.operations.map(item => [item.method, item.algorithm, item.line]), source);
      }
    }
  }
});

test('CommonJS library requires in unresolved forms stay without operations and incomplete', () => {
  for (const { module, name, call, member } of varLibraries) {
    const load = `require('${module}')`;
    const base = `var ${name} = ${load};`;
    for (const source of [
      `${base} ${name} = fake; ${call}`,
      `${base} ${call} ${name} = fake;`,
      `${base} var ${name} = fake; ${call}`,
      `var ${name}; ${base} ${call}`,
      `${call} ${base}`,
      `function f() { ${call} } ${base}`,
      `${base} consume(${name}); ${call}`,
      `${base} module.exports = ${name}; ${call}`,
      `${base} const alias = ${name}; ${call}`,
      `${base} ${name}.${member} = fake; ${call}`,
      `${base} eval(code); ${call}`,
      `if (x) { ${base} } ${call}`,
      `try { ${base} } catch (e) {} ${call}`,
      `let ${name} = ${load}; ${call}`,
      `let ${name} = ${load};`,
      `var ${name}; try { ${name} = ${load}; } catch (e) {} ${call}`,
      `let ${name}; ${name} = ${load}; ${call}`,
      `var { ${member} } = ${load}; ${member}(x);`,
      `let { ${member} } = ${load}; ${member}(x);`,
      `var { ${member}: local } = ${load};`,
      `const { ...rest } = ${load}; rest.${member}(x);`,
      `const { ${member} = fake } = ${load}; ${member}(x);`,
      `const [first] = ${load};`,
      `consume(${load});`,
      `module.exports = ${load};`,
      `var value = ${load}.${member};`,
      `${load}?.${member}(x);`,
      `${load}[dynamic](x);`,
      `${load}.${member}.call(null, x);`,
      `function f() { return ${load}; }`
    ]) {
      for (const file of ['fixture.js', 'fixture.cjs', 'fixture.ts']) {
        const report = analyzeSource(file, source);
        assert.equal(report.status, 'parsed', source);
        assert.deepEqual(report.operations, [], file + ': ' + source);
        assert.equal(report.escapedCryptoBinding, true, file + ': ' + source);
      }
    }
  }
  const page = analyzeSource('page.html', "var jwt = require('jsonwebtoken'); jwt.sign(p, k);");
  assert.deepEqual(page.operations, []);
  assert.equal(page.escapedCryptoBinding, true);
});

test('CommonJS rest destructuring keeps the named operation and stays incomplete', () => {
  const report = analyzeSource('fixture.js',
    "const { sign, ...rest } = require('jsonwebtoken'); sign(p, k, { algorithm: 'RS256' }); rest.verify(t, k);");
  assert.deepEqual(summary(report), [['jsonwebtoken', 'sign', 'RSA']]);
  assert.equal(report.escapedCryptoBinding, true);
});

test('CommonJS library requires that are already read, unused or local are not marked', () => {
  for (const { module, name, call, member, operations } of varLibraries) {
    const load = `require('${module}')`;
    for (const [source, expected] of [
      [`const ${name} = ${load}; ${call}`, operations],
      [`const ${name} = ${load}; consume(${name}); ${call}`, operations],
      [`import ${name} from '${module}'; ${call}`, operations],
      [`const { ${member} } = ${load};`, []],
      [`${load};`, []],
      [`${load}.${member};`, []],
      [`function f(require) { var ${name}; ${name} = require('${module}'); consume(require('${module}')); }`, []],
      [`const require = fake; let ${name} = require('${module}'); ${call}`, []]
    ]) {
      const report = analyzeSource('fixture.js', source);
      assert.equal(report.status, 'parsed', source);
      assert.deepEqual(summary(report), expected, source);
      assert.equal(report.escapedCryptoBinding, undefined, source);
    }
  }
  for (const source of [
    "require('jsonwebtoken').sign(p, k, { algorithm: 'RS256' });",
    "const token = require('jsonwebtoken').sign(p, k, { algorithm: 'RS256' });",
    "const sign = require('jsonwebtoken').sign; sign(p, k, { algorithm: 'RS256' });",
    "const jwt = (require('jsonwebtoken')); jwt.sign(p, k, { algorithm: 'RS256' });"
  ]) {
    const report = analyzeSource('fixture.js', source);
    assert.deepEqual(summary(report), [['jsonwebtoken', 'sign', 'RSA']], source);
    assert.equal(report.escapedCryptoBinding, undefined, source);
  }
});

test('jws and native crypto require behaviour is unchanged', () => {
  for (const [source, operations, escaped] of [
    ["let jws = require('jws'); jws.sign({ header: { alg: 'ES256' } });", [['jws', 'sign', 'P-256']], undefined],
    ["var { sign } = require('jws');", [], true],
    ["var crypto = require('crypto'); crypto.createHash('md5');", [['crypto', 'createHash', 'MD5']], undefined],
    ["let crypto = require('crypto'); crypto.createHash('md5');", [], true]
  ]) {
    const report = analyzeSource('fixture.js', source);
    assert.deepEqual(summary(report), operations, source);
    assert.equal(report.escapedCryptoBinding, escaped, source);
  }
});

test('CommonJS var library scan reports the operation and strict checks can block it', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-var-library-'));
  try {
    await writeFile(join(root, 'package.json'), '{"name":"var-library-fixture","version":"1.0.0","private":true}');
    for (const [tail, status, outcome] of [['', 1, 'blocked'], [' CryptoJS = fake;', 2, 'inconclusive']]) {
      await writeFile(join(root, 'index.js'), "var CryptoJS = require('crypto-js');\nCryptoJS.MD5(x);" + tail);
      const run = spawnSync(process.execPath, [cli, 'check', root, '--policy', policyPath, '--strict'], {
        encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024
      });
      assert.ifError(run.error);
      assert.equal(run.status, status, run.stderr || run.stdout);
      const report = JSON.parse(run.stdout);
      assert.equal(report.check.outcome, outcome);
      assert.deepEqual(report.semanticSkipped, tail ? [{ file: 'index.js', reason: 'crypto-binding-escape' }] : []);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
