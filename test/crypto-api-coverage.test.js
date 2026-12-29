import { test } from 'node:test';
import * as nodeCrypto from 'node:crypto';
import { cryptoApis } from '../packages/scanner/crypto-api-catalog.js';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { scan } from '../packages/scanner/scan.js';
import { scanRestricted } from '../packages/scanner/scan.js';
import { openScope } from '../packages/core/read-source.js';
import { createReportExecutor } from '../packages/agents/executor.js';
import { createReportProtocol } from '../packages/agents/protocol.js';
import { summarizeRestrictedScan } from '../packages/agents/scan-summary.js';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const native = 'node:crypto';
const missing = ['randomBytes', 'randomFill',
  'randomFillSync', 'randomInt', 'randomUUID', 'randomUUIDv7', 'getRandomValues', 'timingSafeEqual',
  'generatePrime', 'generatePrimeSync', 'checkPrime', 'checkPrimeSync', 'X509Certificate', 'Certificate', 'setFips'];
const read = [['generateKey', 'key-generation'], ['generateKeySync', 'key-generation'],
  ['argon2', 'key-derivation'], ['argon2Sync', 'key-derivation'], ['KeyObject.from', 'key-import']];
const web = [['exportKey', 'key-export'], ['getPublicKey', 'key-export'], ['encapsulateBits', 'encapsulation'],
  ['encapsulateKey', 'encapsulation'], ['decapsulateBits', 'decapsulation'], ['decapsulateKey', 'decapsulation']];

function operation(source, method, purpose) {
  const result = analyzeSource('fixture.mjs', source);
  assert.equal(result.nativeCalls, undefined, source);
  assert.deepEqual(result.operations.map(item => [item.method, item.purpose, item.algorithm, item.line]),
    [[method, purpose, null, 2]], source);
}

function locatedEvidence(source, library, method, line = 2) {
  const result = analyzeSource('fixture.mjs', source);
  assert.deepEqual(result.operations, [], source);
  const auxiliary = cryptoApis[library]?.[method]?.classification === 'auxiliary';
  const records = auxiliary ? result.auxiliaryOperations : result.nativeCalls;
  assert.ok(records?.some(item => item.library === library && item.method === method &&
    item.line === line && item.column > 0), source);
  if (auxiliary) assert.equal(result.nativeCalls, undefined, source);
}

test('native functions report bounded auxiliary or warning locations without inventing algorithms', () => {
  for (const method of missing) {
    const call = ['X509Certificate', 'Certificate'].includes(method) ? 'new c.' : 'c.';
    locatedEvidence("import * as c from 'node:crypto';\n" + call + method + '(unknown);', native, method);
  }
  for (const [method, purpose] of read) {
    operation("import * as c from 'node:crypto';\nc." + method + '(unknown);', method, purpose);
  }
  for (const [method, purpose] of web) operation('export {};\ncrypto.subtle.' + method + '(unknown);', method, purpose);
  for (const method of ['getRandomValues', 'randomUUID']) {
    locatedEvidence('export {};\nglobalThis.crypto.' + method + '(unknown);', 'webcrypto-root', method);
  }
  for (const [library, methods] of [['tls', ['connect', 'createServer', 'createSecureContext']],
    ['https', ['createServer', 'Agent']], ['http2', ['createSecureServer']], ['jose', ['decodeJwt', 'decodeProtectedHeader']]]) {
    for (const method of methods) {
      locatedEvidence("import * as c from '" + library + "';\n" + (method === 'Agent' ? 'new ' : '') + 'c.' + method + '(unknown);', library, method);
    }
  }
});

test('native auxiliary or warning evidence follows import forms and ignores shadowed or unrelated names', () => {
  const groups = [[native, missing],
    ['tls', ['connect', 'createServer', 'createSecureContext']],
    ['https', ['createServer', 'Agent']], ['http2', ['createSecureServer']],
    ['jose', ['decodeJwt', 'decodeProtectedHeader']]];
  for (const [library, methods] of groups) {
    for (const method of methods) {
      const [head, tail] = method.split('.');
      const suffix = tail ? '.' + tail : '';
      const prefix = ['X509Certificate', 'Certificate', 'Agent'].includes(method) ? 'new ' : '';
      for (const [declaration, call] of [
        ["import {" + head + " as r} from '" + library + "';", 'r' + suffix],
        ["import * as c from '" + library + "';", 'c.' + method],
        ["import c from '" + library + "';", "c['" + head + "']" + suffix],
        ["const c = require('" + library + "');", 'c.' + method],
        ["const {" + head + ": r} = require('" + library + "');", 'r' + suffix]
      ]) locatedEvidence(declaration + '\n' + prefix + call + '(unknown);', library, method);
    }
  }
  for (const [method, purpose] of read) {
    const [head, tail] = method.split('.');
    const suffix = tail ? '.' + tail : '';
    for (const [declaration, call] of [
      ["import {" + head + " as r} from 'node:crypto';", 'r' + suffix],
      ["import * as c from 'node:crypto';", 'c.' + method],
      ["import c from 'node:crypto';", "c['" + head + "']" + suffix],
      ["const c = require('node:crypto');", 'c.' + method],
      ["const {" + head + ": r} = require('node:crypto');", 'r' + suffix]
    ]) operation(declaration + '\n' + call + '(unknown);', method, purpose);
  }
  for (const [method, purpose] of web) {
    for (const declaration of [
      "import {webcrypto as w} from 'node:crypto';",
      "import * as c from 'node:crypto'; const w = c.webcrypto;",
      "import c from 'node:crypto'; const w = c.webcrypto;",
      "const {webcrypto: w} = require('node:crypto');",
      "const c = require('node:crypto'); const w = c.webcrypto;"
    ]) operation(declaration + '\nw.subtle.' + method + '(unknown);', method, purpose);
  }
  for (const source of [
    'crypto.randomUUID.subtle.digest(unknown);',
    "import * as c from 'node:crypto'; c.randomUUID.subtle.digest(unknown);",
    "function f(require) { const c = require('node:crypto'); c.randomBytes(unknown); }"
  ]) {
    const result = analyzeSource('fixture.mjs', source);
    assert.deepEqual(result.operations, [], source);
    assert.equal(result.nativeCalls, undefined, source);
  }
  for (const method of [...missing, ...read.slice(0, 4).map(item => item[0]), ...web.map(item => item[0]), 'from', 'connect', 'createServer', 'createSecureContext',
    'createSecureServer', 'Agent', 'decodeJwt', 'decodeProtectedHeader']) {
    for (const source of [
      'function ' + method + '() {} ' + method + '(unknown);',
      'function f(' + method + ') { ' + method + '(unknown); }',
      'const c = {}; c.' + method + '(unknown);',
      'function f(crypto) { crypto.subtle.' + method + '(unknown); }'
    ]) {
      const result = analyzeSource('fixture.mjs', source);
      assert.deepEqual(result.operations, [], source);
      assert.equal(result.nativeCalls, undefined, source);
    }
  }
});

test('suspected package terms are closed, bounded and never copy untrusted import names', () => {
  for (const source of [
    "import x from '@vendor/special-crypto-hidden';", "import * as x from 'custom.hash';",
    "const x = require('unfamiliar_cipher');", "const {x} = require('unknown-encryption');",
    "await import('unknown-signature');", "export * from 'unknown-hmac';"
  ]) {
    const result = analyzeSource('fixture.mjs', source);
    assert.equal(result.suspectedTerms?.length, 1, source);
    assert.equal(result.operations.length, 0, source);
    assert.ok(!JSON.stringify(result).includes(source.match(/'([^']+)'/)[1]), source);
  }
  for (const name of ['sshpk', 'otpauth', 'apache-md5', 'unix-crypt-td-js']) {
    assert.deepEqual(analyzeSource('fixture.mjs', "require('" + name + "');").unsupportedLibraries, [name]);
  }
  for (const source of [
    "import x from 'cryptocurrency-icons';", "import x from './crypto';", "import x from '../hash';",
    "import x from 'node:crypto';", "import x from 'crypto-js';", "import type x from 'new-crypto';",
    "function f(require) { require('new-crypto'); }", "if (false) require('new-crypto');"
  ]) assert.equal(analyzeSource('fixture.ts', source).suspectedTerms, undefined, source);
});

test('API, CLI and restricted agent agree on incomplete coverage without emitting operations', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'cryptobridge-api-coverage-'));
  const root = join(workspace, 'app');
  try {
    await mkdir(root);
    await writeFile(join(root, 'package.json'), '{"name":"fixture","version":"1.0.0","private":true}');
    await writeFile(join(root, 'native.mjs'), "import {randomBytes} from 'node:crypto';\nrandomBytes(unknown);");
    await writeFile(join(root, 'web.mjs'), "crypto.subtle.exportKey('jwk', unknown);");
    await writeFile(join(root, 'tls.mjs'), "import {connect} from 'node:tls';\nconnect(unknown);");
    await writeFile(join(root, 'jose.mjs'), "import {decodeJwt} from 'jose';\ndecodeJwt(unknown);");
    await writeFile(join(root, 'unknown.mjs'), "import 'zz-private-crypto-name';");
    await writeFile(join(root, 'tls-mutable.mjs'), "let https = require('https'); https.createServer(o);");
    await writeFile(join(root, 'tls-dynamic.mjs'), "import('node:tls').then(t => t.connect(o));");
    await writeFile(join(root, 'decode.mjs'), "const jwt = require('jsonwebtoken'); jwt.decode(t);");
    await writeFile(join(root, 'ordinary.mjs'), "let https = require('https'); https.get(o); use(https);");
    const result = await scan(root);
    assert.deepEqual(result.operations.map(item => [item.file, item.method, item.algorithm]), [['web.mjs', 'exportKey', null]]);
    assert.equal(result.semanticSkipped.length, 3);
    assert.equal(result.auxiliaryOperations.length, 4);
    assert.equal(result.semanticSkipped.find(item => item.file === 'tls-mutable.mjs').reason, 'crypto-binding-escape');
    assert.equal(result.semanticSkipped.find(item => item.file === 'tls-dynamic.mjs').reason, 'crypto-acquisition-unresolved');
    assert.equal(result.auxiliaryOperations.find(item => item.file === 'decode.mjs').method, 'decode');
    assert.equal(result.semanticSkipped.some(item => item.file === 'ordinary.mjs'), false);
    assert.equal(result.semanticSkipped.find(item => item.file === 'unknown.mjs').reason, 'crypto-library-suspected');
    assert.deepEqual(result.semanticSkipped.find(item => item.file === 'unknown.mjs').suspectedTerms, ['crypto']);
    const command = spawnSync(process.execPath, [cli, 'scan', root], {encoding:'utf8', timeout:30000});
    assert.ifError(command.error);
    assert.equal(command.status, 2, command.stderr);
    const report = JSON.parse(command.stdout);
    assert.deepEqual(report.semanticSkipped, result.semanticSkipped);
    assert.deepEqual(report.auxiliaryOperations, result.auxiliaryOperations);
    assert.deepEqual(report.operations.map(item => item.method), ['exportKey']);
    assert.ok(!command.stdout.includes('zz-private-crypto-name'));
    const summary = summarizeRestrictedScan(await scanRestricted(await openScope(root)));
    assert.equal(summary.status, 'available');
    assert.equal(summary.counts.staticOperations, 1);
    assert.equal(summary.coverage.semanticSkips, 3);
    assert.equal(summary.counts.auxiliaryOperations, 4);
    assert.equal(summary.coverage.analysisIncomplete, true);
    const executor = await createReportExecutor(workspace, { reports: [], projects: [{ id: 'app', path: 'app' }] });
    const protocol = createReportProtocol(executor);
    await protocol({ jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    await protocol({ jsonrpc: '2.0', method: 'notifications/initialized' });
    const response = await protocol({ jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: { name: 'scan_project', arguments: { projectId: 'app' } } });
    assert.deepEqual(JSON.parse(response.result.content[0].text), summary);
  } finally {
    await rm(workspace, {recursive:true, force:true});
  }
});

test('catalog classifies every function exposed by this Node runtime and its Web Crypto objects', () => {
  const names = value => Object.keys(value).filter(name => typeof value[name] === 'function').sort();
  for (const method of names(nodeCrypto)) {
    assert.ok(cryptoApis['node:crypto'][method], method);
    const statics = Object.getOwnPropertyNames(nodeCrypto[method]).filter(name =>
      !['length', 'name', 'prototype', 'arguments', 'caller'].includes(name) &&
      typeof Object.getOwnPropertyDescriptor(nodeCrypto[method], name)?.value === 'function');
    for (const name of statics) assert.ok(cryptoApis['node:crypto'][method + '.' + name], method + '.' + name);
  }
  for (const [library, target] of [['webcrypto', nodeCrypto.webcrypto.subtle],
    ['webcrypto-root', nodeCrypto.webcrypto]]) {
    for (const method of Object.getOwnPropertyNames(Object.getPrototypeOf(target))) {
      if (method !== 'constructor' && typeof Object.getOwnPropertyDescriptor(Object.getPrototypeOf(target), method)?.value === 'function') {
        assert.ok(cryptoApis[library][method], library + '.' + method);
      }
    }
  }
});

test('every catalogued non-query API produces an operation, auxiliary evidence or a located warning', () => {
  for (const [library, methods] of Object.entries(cryptoApis)) {
    for (const [method, entry] of Object.entries(methods)) {
      assert.ok(['operation', 'auxiliary', 'warning', 'not-cryptographic'].includes(entry.classification));
      assert.ok(entry.reason.length);
      const webCrypto = library === 'webcrypto' || library === 'webcrypto-root';
      const source = (webCrypto ? 'export {};' : "import * as c from '" + library + "';") +
        '\n' + (webCrypto ? (library === 'webcrypto' ? 'crypto.subtle.' : 'crypto.') : 'c.') + method + '(unknown);';
      const result = analyzeSource('fixture.mjs', source);
      const operations = result.operations.filter(item => item.line === 2 && item.method === method);
      const warnings = result.nativeCalls?.filter(item => item.library === library && item.method === method && item.line === 2) ?? [];
      const auxiliaries = result.auxiliaryOperations.filter(item => item.library === library && item.method === method && item.line === 2);
      if (entry.classification === 'auxiliary') {
        assert.equal(auxiliaries.length, 1, library + '.' + method);
        assert.equal(operations.length + warnings.length, 0, method);
      } else if (entry.classification === 'not-cryptographic') {
        assert.equal(operations.length + warnings.length + auxiliaries.length, 0, method);
      } else {
        assert.ok(operations.length > 0 || warnings.length === 1, library + '.' + method);
        assert.ok(!operations.length || !warnings.length, method);
      }
      if (warnings.length) assert.equal(result.operations.length, 0, method);
    }
  }
});

test('warnings stay bounded and coexist with earlier coverage reasons', async () => {
  const source = "import {setFips} from 'node:crypto';\n" + 'setFips(unknown);\n'.repeat(40);
  const analyzed = analyzeSource('fixture.mjs', source);
  assert.equal(analyzed.nativeCalls.length, 32);
  assert.equal(analyzed.nativeCallLimitReached, true);
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-coverage-bound-'));
  try {
    await writeFile(join(root, 'mixed.mjs'), source + "import 'other-cipher'; require('bcryptjs');");
    const result = await scan(root);
    assert.equal(result.coverage.truncated, true);
    assert.equal(result.semanticSkipped.length, 1);
    const [entry] = result.semanticSkipped;
    assert.equal(entry.reason, 'crypto-library-unsupported');
    assert.deepEqual(entry.libraries, ['bcryptjs']);
    assert.deepEqual(entry.suspectedTerms, ['cipher']);
    assert.equal(entry.nativeCallLimitReached, true);
    assert.equal(entry.nativeCalls.length, 32);
  } finally {
    await rm(root, {recursive:true, force:true});
  }
});

test('auxiliary constructor aliases follow only closed immutable references without expanding operation recognition', () => {
  for (const [declaration, call, library, method] of [
    ["import https from 'node:https'; const Agent = https.Agent;", 'new Agent(unknown);', 'https', 'Agent'],
    ["import * as h from 'node:https'; const {Agent: A} = h;", 'new A(unknown);', 'https', 'Agent'],
    ["const h = require('node:https'); const A = h.Agent; const B = A;", 'new B(unknown);', 'https', 'Agent'],
    ["import * as c from 'node:crypto'; const Cert = c.X509Certificate;", 'new Cert(unknown);', native, 'X509Certificate'],
    ["import * as c from 'node:crypto'; const alias = c;", "new alias.X509Certificate(unknown); alias.createHash('sha256');", native, 'X509Certificate']
  ]) locatedEvidence(declaration + '\n' + call, library, method);
  for (const source of [
    "import https from 'node:https'; let A = https.Agent; A = Other; new A(unknown);",
    "import https from 'node:https'; const A = https.Agent; consume(A); new A(unknown);",
    "import https from 'node:https'; const A = https.Agent; function f(A) { new A(unknown); }",
    "import https from 'node:https'; https.Agent = Other; const A = https.Agent; new A(unknown);"
  ]) {
    const result = analyzeSource('fixture.mjs', source);
    assert.deepEqual(result.operations, [], source);
    assert.equal(result.nativeCalls, undefined, source);
  }
});

test('unchanged TLS var bindings report auxiliary call locations without operations', () => {
  for (const [source, library, method] of [
    ["var tls = require('tls');\ntls.connect(o);", 'tls', 'connect'],
    ["var https = require('https');\nhttps.createServer(o);", 'https', 'createServer'],
    ["var { createServer } = require('https');\ncreateServer(o);", 'https', 'createServer'],
    ["var h = require('node:http2');\nh.createSecureServer(o);", 'http2', 'createSecureServer'],
    ["var {connect: c} = require('node:tls');\nc(o);", 'tls', 'connect'],
    ["import h from 'https'; const {createServer: serve} = h;\nserve(o);", 'https', 'createServer']
  ]) {
    locatedEvidence(source, library, method);
    const result = analyzeSource('fixture.mjs', source);
    assert.equal(result.escapedCryptoBinding, undefined, source);
    assert.equal(result.unresolvedCryptoAcquisition, undefined, source);
  }
});

test('unresolved TLS usage reports file-level evidence without inventing call details', () => {
  for (const source of [
    "let https = require('https'); https.createServer(o);",
    "import('node:tls').then(t => t.connect(o));",
    "import https from 'node:https'; use(https.createServer);",
    "let h = require('node:http2'); h.createSecureServer(o);",
    "let {connect} = require('tls'); connect(o);",
    "var h = require('https'); h = other; h.createServer(o);",
    "import {connect} from 'tls'; use(connect);",
    "import {createServer} from 'https'; consume({createServer});",
    "let {connect} = require('tls'); consume({connect});",
    "import {createServer} from 'https'; export {createServer};",
    "import {createServer} from 'https'; export {createServer as serve};",
    "import https from 'https'; const {createServer} = https; consume(createServer);",
    "import https from 'https'; const {createServer: serve} = https; consume({serve});",
    "import https from 'https'; let {createServer} = https; createServer(o);",
    "export {createServer as serve} from 'node:https';",
    "import https from 'https'; const h = https; consume(h.createServer);",
    "import https from 'https'; https?.createServer(o);",
    "import('node:tls').then(({connect}) => connect(o));"
  ]) {
    const result = analyzeSource('fixture.mjs', source);
    assert.deepEqual(result.operations, [], source);
    assert.ok(result.escapedCryptoBinding || result.unresolvedCryptoAcquisition, source);
    assert.equal(result.nativeCalls, undefined, source);
  }
});

test('ordinary HTTPS usage and module-only references do not report TLS evidence', () => {
  for (const source of [
    "import https from 'https'; https.request(o);",
    "const https = require('https'); https.get(o);",
    "let https = require('https'); https.request(o);",
    "var https = require('https'); https.get(o);",
    "var {get} = require('https'); get(o);",
    "import https from 'node:https';",
    "import https from 'node:https'; use(https);",
    "import https from 'node:https'; consume({https});",
    "import https from 'node:https'; export {https};",
    "export {request as req} from 'node:https';",
    "import https from 'https'; const {get} = https; consume(get);",
    "import {createServer} from 'https'; export type {createServer};",
    "let https = require('https'); use(https);",
    "import('node:https').then(h => h.request(o));",
    "function f(require) { let h = require('https'); h.createServer(o); }",
    "const https = {}; use(https.createServer);"
  ]) {
    const result = analyzeSource('fixture.mjs', source);
    assert.deepEqual(result.operations, [], source);
    assert.equal(result.nativeCalls, undefined, source);
    assert.equal(result.escapedCryptoBinding, undefined, source);
    assert.equal(result.unresolvedCryptoAcquisition, undefined, source);
  }
});

test('JWT and JWS decoding without verification is auxiliary located evidence', () => {
  for (const [library, name] of [['jsonwebtoken', 'jwt'], ['jws', 'jws']]) {
    assert.equal(cryptoApis[library]?.decode?.classification, 'auxiliary', library);
    locatedEvidence("const " + name + " = require('" + library + "');\n" + name + ".decode(t);", library, 'decode');
    locatedEvidence("import {decode} from '" + library + "';\ndecode(t);", library, 'decode');
  }
});

test('ambiguous package terms exclude closed UI, routing and data structure words', () => {
  for (const name of ['react-router-hash-link', 'hash-router', 'location-hash', 'hash-map', 'hash-set',
    'geo-hash', 'postcss-hash', 'rollup-plugin-hash', 'signature_pad', 'signature-pad',
    'react-signature-canvas', 'react-native-signature-canvas', 'email-signature',
    'function-signature', 'method-signature', 'input-otp', 'react-otp-input']) {
    const result = analyzeSource('fixture.mjs', "import '" + name + "';");
    assert.deepEqual(result.operations, [], name);
    assert.equal(result.suspectedTerms, undefined, name);
    assert.equal(result.unsupportedLibraries, undefined, name);
  }
  for (const name of ['object-hash', 'create-hash', 'hash.js', 'content-hash', 'http-signature',
    'cookie-signature', '@vendor/signature', 'hash-map-crypto', 'react-signature-rsa']) {
    const result = analyzeSource('fixture.mjs', "import '" + name + "';");
    assert.ok(result.suspectedTerms?.length || result.unsupportedLibraries?.length, name);
    assert.deepEqual(result.operations, [], name);
  }
});

test('verified cryptographic package names produce unsupported-library evidence', () => {
  for (const name of ['jsrsasign', 'ed2curve', 'eccrypto', 'blake3', 'blake2b', 'mlkem',
    'selfsigned', 'diffie-hellman', '@node-rs/jsonwebtoken', 'iron-webcrypto',
    'openid-client', 'oauth4webapi', 'acme-client']) {
    const result = analyzeSource('fixture.mjs', "require('" + name + "');");
    assert.deepEqual(result.unsupportedLibraries, [name], name);
    assert.deepEqual(result.operations, [], name);
  }
});

test('JWT and JWS signing and verification remain operations alongside auxiliary decoding', () => {
  for (const [library, calls] of [
    ['jsonwebtoken', "x.sign(p, k, {algorithm: 'HS256'}); x.verify(t, k, {algorithms: ['HS256']});"],
    ['jws', "x.sign({header: {alg: 'HS256'}, payload: p, secret: k}); x.verify(t, 'HS256', k);"]
  ]) {
    const prefix = "const x = require('" + library + "');\n" + calls;
    const before = analyzeSource('fixture.mjs', prefix);
    const after = analyzeSource('fixture.mjs', prefix + '\nx.decode(t);');
    assert.deepEqual(before.operations.map(item => item.method), ['sign', 'verify'], library);
    assert.deepEqual(after.operations, before.operations, library);
    assert.equal(after.auxiliaryOperations?.[0]?.method, 'decode', library);
  }
});

test('an unverified exact package name is not promoted to the fixed library list', () => {
  const result = analyzeSource('fixture.mjs', "import 'minisign';");
  assert.equal(result.unsupportedLibraries, undefined);
});

test('TLS wildcard value re-exports report file uncertainty without confirmed operations', () => {
  for (const source of [
    "export * from 'https';",
    "export * from 'node:tls';",
    "export * from 'node:http2';",
    "export * as secure from 'node:https';"
  ]) {
    const result = analyzeSource('fixture.mjs', source);
    assert.deepEqual(result.operations, [], source);
    assert.ok(result.escapedCryptoBinding || result.unresolvedCryptoAcquisition, source);
    assert.equal(result.nativeCalls, undefined, source);
  }
  for (const source of ["export type * from 'https';", "export * from './https';", "export * from 'path';"]) {
    const result = analyzeSource('fixture.ts', source);
    assert.equal(result.escapedCryptoBinding, undefined, source);
    assert.equal(result.unresolvedCryptoAcquisition, undefined, source);
    assert.equal(result.nativeCalls, undefined, source);
  }
});
