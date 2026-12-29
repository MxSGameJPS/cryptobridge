import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyzeSource, createSourceResolver } from '../packages/scanner/semantic.js';
import { scan, scanRestricted } from '../packages/scanner/scan.js';
import { openScope } from '../packages/core/read-source.js';
import { createReportExecutor } from '../packages/agents/executor.js';
import { createReportProtocol } from '../packages/agents/protocol.js';
import { summarizeRestrictedScan } from '../packages/agents/scan-summary.js';
import { pnpmV9Packages } from '../packages/inventory/pnpm-v9.js';
import { inventory } from '../packages/inventory/index.js';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const hashSource = "import { createHash } from 'node:crypto';\nimport { algorithm } from './config';\ncreateHash(algorithm);";
const config = "export const algorithm = 'sha256';";

function imported(files, source = hashSource, directories) {
  const lookup = createSourceResolver(new Map(Object.entries({ ...files, 'app.mjs': source })), undefined, directories);
  const result = analyzeSource('app.mjs', source, lookup);
  assert.equal(result.status, 'parsed');
  assert.equal(result.operations.length, 1);
  assert.equal(result.operations[0].line, 3);
  return result.operations[0];
}

test('extensionless relative imports and directory indexes follow exactly one admitted candidate', () => {
  for (const name of ['config.js', 'config.jsx', 'config.mjs', 'config.cjs', 'config.ts', 'config.tsx',
    'config.mts', 'config.cts', 'config/index.js', 'config/index.ts']) {
    const result = imported({ [name]: config });
    assert.equal(result.algorithm, 'SHA-256', name);
    assert.deepEqual(result.valueSources, [name]);
  }
  for (const files of [
    {}, { 'config.js': config, 'config.ts': config },
    { 'config.js': config, 'config/index.js': config },
    { 'config/index.js': config, 'config/index.ts': config },
    { 'config.js': config, 'config.ts': 'invalid {' },
    { 'config.js': 'export let algorithm = dynamic;' }
  ]) assert.equal(imported(files).algorithm, null);
  for (const specifier of ['../config', 'config', './config?query', './config#name']) {
    assert.equal(imported({ 'config.js': config }, hashSource.replace('./config', specifier)).algorithm, null);
  }
  assert.equal(imported({ 'config.js': config }, hashSource, new Map([
    ['.', new Set(['app.mjs', 'config.js', 'config.ts'])]
  ])).algorithm, null);
  assert.equal(imported({ 'config.js': config }, hashSource, new Map([
    ['.', new Set(['app.mjs', 'config.js', 'config'])]
  ])).algorithm, null);
});

const sign = "signAsync('sha256', data, key);";
const imports = [
  ["import { promisify } from 'node:util'; import { sign } from 'node:crypto';", 'promisify(sign)'],
  ["import * as u from 'util'; import * as c from 'crypto';", 'u.promisify(c.sign)'],
  ["import u from 'node:util'; import c from 'node:crypto';", 'u.promisify(c.sign)'],
  ["const u = require('util'); const c = require('crypto');", 'u.promisify(c.sign)'],
  ["const {promisify: p} = require('node:util'); const {sign: s} = require('node:crypto');", 'p(s)']
];

test('native promisify resolves immutable wrappers at invocation lines, not creation', () => {
  for (const [declaration, initializer] of imports) {
    const source = declaration + '\nconst signAsync = ' + initializer + ';\n' + sign;
    const result = analyzeSource('fixture.mjs', source);
    assert.equal(result.operations.length, 1, source);
    assert.equal(result.operations[0].method, 'sign');
    assert.equal(result.operations[0].algorithm, 'SHA-256');
    assert.equal(result.operations[0].line, 3);
    assert.equal(result.escapedCryptoBinding, undefined, source);
    assert.deepEqual(analyzeSource('fixture.mjs', declaration + '\nconst signAsync = ' + initializer + ';').operations, []);
    const uncertain = analyzeSource('fixture.mjs', source.replace("'sha256'", 'unknown'));
    assert.equal(uncertain.operations[0].algorithm, null);
  }
  const warning = analyzeSource('fixture.mjs', "import {promisify} from 'util'; import {randomBytes} from 'crypto';\nconst random = promisify(randomBytes);\nrandom(32);");
  assert.deepEqual(warning.operations, []);
  assert.ok(warning.auxiliaryOperations?.some(item => item.method === 'randomBytes' && item.line === 3));
});

test('promisified callback crypto methods retain direct call algorithm evidence and warnings', () => {
  const methods = [
    ['sign', "'sha256', data, key"], ['verify', "'sha256', data, key, signature"],
    ['generateKeyPair', "'rsa', {modulusLength: 2048}"], ['pbkdf2', "p, salt, 1000, 32, 'sha256'"],
    ['scrypt', "p, salt, 32"], ['hkdf', "'sha256', input, salt, info, 32"],
    ['encapsulate', 'key'], ['decapsulate', 'key, ciphertext'],
    ['generateKey', "'aes', {length: 256}"], ['argon2', "'argon2id', opts"],
    ['randomBytes', '32'], ['randomFill', 'buf'], ['randomInt', '10'],
    ['generatePrime', '256'], ['checkPrime', 'prime']
  ];
  for (const [method, args] of methods) {
    const prefix = "import {promisify} from 'node:util'; import * as c from 'node:crypto';";
    const direct = analyzeSource('fixture.mjs', prefix + '\n\nc.' + method + '(' + args + ');');
    const wrapped = analyzeSource('fixture.mjs', prefix + '\nconst wrapped = promisify(c.' + method + ');\nwrapped(' + args + ');');
    assert.ok(direct.operations.length || direct.nativeCalls?.length || direct.auxiliaryOperations.length, method);
    assert.deepEqual(wrapped.operations, direct.operations, method);
    assert.deepEqual(wrapped.nativeCalls, direct.nativeCalls, method);
    assert.deepEqual(wrapped.auxiliaryOperations, direct.auxiliaryOperations, method);
    assert.equal(wrapped.escapedCryptoBinding, undefined, method);
  }
  const shared = analyzeSource('fixture.mjs', "import {promisify} from 'util'; import * as c from 'crypto'; const a = promisify(c.sign); const b = promisify(c.verify); a('sha256', d, k); b('sha256', d, k, s);");
  assert.deepEqual(shared.operations.map(item => item.method), ['sign', 'verify']);
  assert.equal(shared.escapedCryptoBinding, undefined);
});

test('promisify refuses mutable, escaped, spoofed or non-callback bindings', () => {
  const [prefix, initializer] = imports[0];
  for (const body of [
    'let signAsync = ' + initializer + '; ' + sign,
    'var signAsync = ' + initializer + '; ' + sign,
    'const signAsync = ' + initializer + '; signAsync = other; ' + sign,
    'const signAsync = ' + initializer + '; consume(signAsync); ' + sign,
    'const signAsync = ' + initializer + '; signAsync.call(null, data, key);',
    'function run(promisify) { const signAsync = ' + initializer + '; ' + sign + ' }',
    'function run(sign) { const signAsync = ' + initializer + '; ' + sign + ' }',
    'const signAsync = promisify(unknown); ' + sign,
    'const signAsync = promisify(sign, other); ' + sign,
    'const signAsync = promisify(sign); function f(signAsync) { ' + sign + ' }'
  ]) assert.deepEqual(analyzeSource('fixture.mjs', prefix + '\n' + body).operations, [], body);
  for (const source of [
    "import {sign} from 'crypto'; function promisify(x) { return x; } const signAsync = promisify(sign); " + sign,
    "import {sign} from 'crypto'; const u = {promisify: fn}; const signAsync = u.promisify(sign); " + sign,
    "const u = require('util'); const c = require('crypto'); u.promisify = other; const signAsync = u.promisify(c.sign); " + sign,
    "const u = require('util'); const c = require('crypto'); c.sign = other; const signAsync = u.promisify(c.sign); " + sign,
    "import {promisify} from 'util'; import {createHash} from 'crypto'; const wrap = promisify(createHash); wrap('sha256');",
    "import {promisify} from 'util'; import {sign} from 'crypto'; sign[custom] = other; const signAsync = promisify(sign); " + sign
  ]) assert.deepEqual(analyzeSource('fixture.mjs', source).operations, [], source);
});

test('TLS instanceof is silent, class inheritance and conditional catalog members warn without operations', () => {
  const positives = [
    "import {Agent} from 'https'; class A extends Agent {}",
    "import h from 'https'; const A = class extends h.Agent {};",
    "const m = x ? require('https') : require('http'); m.createServer(o);",
    "const m = x ? require('http2') : require('tls'); m.connect(o);",
    "const m = x ? require('http') : require('https'); const {createServer} = m; createServer(o);"
  ];
  for (const source of positives) {
    const result = analyzeSource('fixture.ts', source);
    assert.deepEqual(result.operations, [], source);
    assert.equal(result.escapedCryptoBinding, true, source);
    assert.equal(result.nativeCalls, undefined, source);
  }
  for (const source of [
    "import https from 'https'; x instanceof https.Agent;",
    "import {Agent} from 'https'; x instanceof Agent;",
    "import {Agent} from 'https'; x instanceof (Agent);",
    "const {Agent} = require('https'); x instanceof Agent;",
    "import {Agent} from 'https'; interface A extends Agent {}",
    "import {Agent} from 'https'; class A implements Agent {}",
    "const m = x ? require('https') : require('http'); m.get(o);",
    "const m = x ? require('https') : require('http'); m.request(o);",
    "const m = x ? require('tls') : require('http'); m.createSecureServer(o);",
    "const m = x ? require('http2') : require('http'); m.connectUnrelated(o);",
    "function f(require) { const m = x ? require('https') : require('http'); m.createServer(o); }",
    "const Agent = class {}; class A extends Agent {}"
  ]) {
    const result = analyzeSource('fixture.ts', source);
    assert.deepEqual(result.operations, [], source);
    assert.equal(result.escapedCryptoBinding, undefined, source);
    assert.equal(result.unresolvedCryptoAcquisition, undefined, source);
    assert.equal(result.nativeCalls, undefined, source);
  }
});

const projectLock = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      jose:\n        specifier: 5.1.2\n        version: 5.1.2\n      bcryptjs:\n        specifier: 3.0.3\n        version: 3.0.3\npackages:\n  jose@5.1.2: {}\n  bcryptjs@3.0.3: {}\nsnapshots:\n  jose@5.1.2: {}\n  bcryptjs@3.0.3: {}\n";
const toolsLock = key => "lockfileVersion: '9.0'\n" + key + ":\n  tool: 1.0.0\npackages:\n  jose@1.0.0: {}\n  bcryptjs@1.0.0: {}\n";
const multi = (key = 'configDependencies') => '---\n' + toolsLock(key) + '---\n' + projectLock;

test('pnpm accepts only an opening marker and two v9 documents with a tools first document', () => {
  const known = new Set(['jose', 'bcryptjs']);
  const expected = pnpmV9Packages(projectLock, known);
  for (const key of ['configDependencies', 'packageManagerDependencies']) {
    assert.deepEqual(pnpmV9Packages(multi(key), known), expected);
    assert.deepEqual(pnpmV9Packages(multi(key).replace(/\n/g, '\r\n'), known), expected);
  }
  assert.deepEqual(pnpmV9Packages("---\nlockfileVersion: '9.0'\nconfigDependencies: {}\n---\n" + projectLock, known), expected);
  for (const value of [
    multi().slice(4), '\n' + multi(), multi().replace('configDependencies', 'settings'),
    multi().replace("'9.0'", "'8.0'"), multi().replace(projectLock, projectLock.replace("'9.0'", "'8.0'")),
    multi() + '---\n' + projectLock, '---\n' + projectLock, multi().replace('---\n' + projectLock, '...\n' + projectLock),
    multi().replace('configDependencies:', 'configDependencies: &anchor'),
    multi().replace('configDependencies:', 'configDependencies:\nconfigDependencies:'),
    multi().replace('configDependencies:', 'settings:\n  configDependencies:')
  ]) assert.equal(pnpmV9Packages(value, known), undefined, value);
  assert.throws(() => pnpmV9Packages(multi().replace('  tool: 1.0.0', '  tool: ' + 'x'.repeat(8193)), known), /limit/);
});

test('extensionless imports, promisify, TLS and pnpm agree in API, CLI and restricted MCP', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'cryptobridge-follow-code-'));
  const root = join(workspace, 'app');
  try {
    await mkdir(root);
    await mkdir(join(root, 'config'));
    await writeFile(join(root, 'package.json'), '{"name":"fixture","version":"1.0.0","private":true,"dependencies":{"bcryptjs":"3.0.3","jose":"5.1.2"}}');
    await writeFile(join(root, 'config', 'index.js'), config);
    await writeFile(join(root, 'hash.mjs'), hashSource);
    await writeFile(join(root, 'sign.mjs'), imports[0][0] + '\nconst signAsync = ' + imports[0][1] + ';\n' + sign);
    await writeFile(join(root, 'tls.mjs'), "const m = x ? require('https') : require('http'); m.createServer(o);");
    await writeFile(join(root, 'bcrypt.mjs'), "import bcrypt from 'bcryptjs'; bcrypt.hash(p, 10);");
    await writeFile(join(root, 'pnpm-lock.yaml'), multi());
    const report = await scan(root);
    assert.equal(report.operations.length, 3);
    assert.equal(report.operations.find(item => item.file === 'hash.mjs').algorithm, 'SHA-256');
    assert.equal(report.operations.find(item => item.file === 'sign.mjs').algorithm, 'SHA-256');
    assert.deepEqual(report.operations.find(item => item.file === 'bcrypt.mjs').libraryVersion, { status: 'verified', version: '3.0.3' });
    assert.equal(report.semanticSkipped.find(item => item.file === 'tls.mjs').reason, 'crypto-binding-escape');
    const deps = await inventory(root);
    assert.equal(deps.lockfiles.find(item => item.file === 'pnpm-lock.yaml').status, 'partial');
    assert.deepEqual(deps.lockfilePackages.map(item => item.version), ['3.0.3', '5.1.2']);
    assert.deepEqual(deps.lockfileGraphs[0].traces.map(item => item.descriptor), ['bcryptjs@3.0.3', 'jose@5.1.2']);
    const command = spawnSync(process.execPath, [cli, 'scan', root], { encoding: 'utf8', timeout: 30000 });
    assert.ifError(command.error);
    assert.equal(command.status, 2, command.stderr);
    assert.deepEqual(JSON.parse(command.stdout).operations, report.operations.map(item => ({ ...item, status: 'verify-context' })));
    assert.deepEqual(JSON.parse(command.stdout).semanticSkipped, report.semanticSkipped);
    const summary = summarizeRestrictedScan(await scanRestricted(await openScope(root)));
    assert.equal(summary.counts.staticOperations, 3);
    assert.equal(summary.coverage.semanticSkips, report.semanticSkipped.length);
    const executor = await createReportExecutor(workspace, { reports: [], projects: [{ id: 'app', path: 'app' }] });
    const protocol = createReportProtocol(executor);
    await protocol({ jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    await protocol({ jsonrpc: '2.0', method: 'notifications/initialized' });
    const response = await protocol({ jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: { name: 'scan_project', arguments: { projectId: 'app' } } });
    assert.deepEqual(JSON.parse(response.result.content[0].text), summary);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});
