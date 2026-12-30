// SPDX-FileCopyrightText: 2026 Saulo Pavanello
// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { openScope } from '../packages/core/read-source.js';
import { scan, scanRestricted } from '../packages/scanner/scan.js';
import { summarizeRestrictedScan, validateScanSummary } from '../packages/agents/scan-summary.js';
import { toCbom } from '../packages/reports/cbom.js';
import { project, both, installed } from './adapter-fixtures.js';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const manifest = { name: 'fixture', version: '1.0.0', private: true };
const versions = [['otpauth', '9.6.0'], ['apache-md5', '1.1.8'], ['unix-crypt-td-js', '1.1.4']];
const lock = installed(...versions);

const read = (source, file = 'a.cjs') => analyzeSource(file, source);
const warned = result => result.unsupportedLibraries ?? [];
const found = result => result.operations.map(item => [item.method, item.algorithm ?? item.possibleAlgorithms?.[0] ?? null]);
const aux = result => result.auxiliaryOperations.map(item => [item.method, item.category]);
const extension = source => /^import /.test(source) ? 'a.mjs' : 'a.cjs';

// EN: Confirmed operations through the same state the version check upgrades.
// ES: Operaciones confirmadas por el mismo estado que eleva la comprobación de versión.
// PT: Operações confirmadas pelo mesmo estado que a conferência de versão eleva.
async function scanned(sources, locked = lock) {
  let report;
  const files = { ...sources, 'package.json': manifest, ...(locked ? { 'package-lock.json': locked } : {}) };
  await project(files, async root => {
    const [full, restricted] = await both(root);
    assert.deepEqual(restricted.operations, full.operations);
    assert.deepEqual(restricted.auxiliaryOperations, full.auxiliaryOperations);
    assert.deepEqual(restricted.semanticSkipped, full.semanticSkipped);
    report = full;
  });
  return report;
}

const of = (report, file) => ({
  operations: report.operations.filter(item => item.file === file),
  auxiliary: report.auxiliaryOperations.filter(item => item.file === file),
  reason: report.semanticSkipped.find(item => item.file === file)?.reason
});

test('every import form is read on the right line with a verified version', async () => {
  const forms = [];
  for (const [library, algorithm] of [['apache-md5', 'MD5'], ['unix-crypt-td-js', 'DES']]) {
    for (const [extension, source] of [['mjs', `import f from '${library}';\nf(a, b);`],
      ['mjs', `import * as f from '${library}';\nf(a, b);`], ['mjs', `import { default as f } from '${library}';\nf(a, b);`],
      ['cjs', `const f = require('${library}');\nf(a, b);`], ['cjs', `\nrequire('${library}')(a, b);`],
      ['cjs', `const { default: f } = require('${library}');\nf(a, b);`],
      ['ts', `import f = require('${library}');\nf(a, b);`]]) {
      forms.push({ extension, source, library, method: 'default', algorithm, purpose: 'password-hashing' });
    }
  }
  for (const [extension, source] of [['mjs', "import { TOTP } from 'otpauth';\nTOTP.generate({ secret });"],
    ['mjs', "import * as o from 'otpauth';\no.TOTP.generate({ secret });"],
    ['mjs', "import o from 'otpauth';\no.TOTP.generate({ secret });"],
    ['mjs', "import { TOTP as T } from 'otpauth';\nT.generate({ secret });"],
    ['cjs', "const o = require('otpauth');\no.TOTP.generate({ secret });"],
    ['cjs', "\nrequire('otpauth').TOTP.generate({ secret });"],
    ['cjs', "const { TOTP } = require('otpauth');\nTOTP.generate({ secret });"],
    ['cjs', "const T = require('otpauth').TOTP;\nT.generate({ secret });"]]) {
    forms.push({ extension, source, library: 'otpauth', method: 'TOTP.generate', algorithm: 'HMAC', purpose: 'mac' });
  }
  const report = await scanned(Object.fromEntries(forms.map((form, index) => ['f' + index + '.' + form.extension, form.source])));
  forms.forEach((form, index) => {
    const { operations, reason } = of(report, 'f' + index + '.' + form.extension);
    assert.deepEqual(operations.map(item => [item.library, item.method, item.algorithm, item.purpose, item.line,
      item.libraryVersion.status]), [[form.library, form.method, form.algorithm, form.purpose, 2, 'verified']], form.source);
    assert.equal(reason, undefined, form.source);
  });
});

test('two password hashes under local names are two operations without warning', async () => {
  const report = await scanned({ 'a.mjs': "import first from 'apache-md5';\nimport second from 'unix-crypt-td-js';\n" +
    'export const check = (p, hash) => first(p, hash) === hash || second(p, hash) === hash;\n' });
  assert.deepEqual(report.operations.map(item => [item.library, item.algorithm]),
    [['apache-md5', 'MD5'], ['unix-crypt-td-js', 'DES']]);
  assert.deepEqual(report.semanticSkipped, []);
});

test('instance calls take the hash of their constructor', async () => {
  const sources = {
    'totp.mjs': "import { TOTP } from 'otpauth';\nconst totp = new TOTP({ algorithm: 'SHA1', secret });\ntotp.validate({ token, window });",
    'hotp.mjs': "import { HOTP } from 'otpauth';\nconst h = new HOTP({ algorithm: 'sha-256', secret });\nh.generate();\nh.toString(); h.counter; h.secret.base32;",
    'chain.cjs': "const o = require('otpauth');\nnew o.TOTP({ secret, algorithm: 'SHA512' }).generate();",
    'static.mjs': "import { HOTP, TOTP } from 'otpauth';\nHOTP.validate({ token, secret, algorithm: 'SHA384' });\nTOTP.validate({ token, secret });"
  };
  const report = await scanned(sources);
  const expect = { 'totp.mjs': [['TOTP.validate', 'SHA-1']], 'hotp.mjs': [['HOTP.generate', 'SHA-256']],
    'chain.cjs': [['TOTP.generate', 'SHA-512']], 'static.mjs': [['HOTP.validate', 'SHA-384'], ['TOTP.validate', 'SHA-1']] };
  for (const [file, list] of Object.entries(expect)) {
    const { operations, auxiliary, reason } = of(report, file);
    assert.deepEqual(operations.map(item => [item.method, item.algorithm, item.parameters?.configuredHash]),
      list.map(([method, hash]) => [method, 'HMAC', hash]), file);
    assert.deepEqual([auxiliary, reason], [[], undefined], file);
  }
});

const head = "const { TOTP } = require('otpauth');\n";
const build = 'new TOTP({ secret })';

test('local factories and private methods are followed', () => {
  for (const source of [
    `function build() { return ${build}; }\nbuild().validate(t);`,
    `function build(s) { const secret = s; return ${build}; }\nconst totp = build(a);\ntotp.generate();`,
    `const build = () => ${build};\nbuild().generate();`,
    `const build = function () { return ${build}; };\nbuild().generate();`,
    `const make = () => ${build};\nconst build = () => make();\nbuild().generate();`,
    `class A { private build() { return ${build}; } run() { return this.build().generate(); } }`,
    `const totp = ${build};\nconst other = totp;\nother.generate();`
  ]) {
    const result = read(head + source, 'a.ts');
    assert.equal(result.operations.length, 1, source);
    assert.deepEqual(warned(result), [], source);
  }
});

test('anything that cannot be followed warns and reports no instance call', () => {
  const typeParameter = '<T>';
  for (const source of [
    `class A { build() { return ${build}; } run() { this.build().generate(); } }`,
    `export function build() { return ${build}; }\nbuild().generate();`,
    `function build() { return ${build}; }\nuse(build);\nbuild().generate();`,
    `class A { private build() { return ${build}; } run() { this['build']().generate(); this.build().generate(); } }`,
    `class A { private build() { return ${build}; } run(n) { this[n](); this.build().generate(); } }`,
    `class A { private build() { return ${build}; } run() { const { build } = this; this.build().generate(); } }`,
    `class A${typeParameter} { private build() { return ${build}; } run() { this.build().generate(); } }`,
    `async function build() { return ${build}; }\nbuild().generate();`,
    `function build(x) { if (x) return ${build}; return ${build}; }\nbuild(1).generate();`,
    `const totp = ${build};\ntotp.algorithm = 'SHA256';\ntotp.generate();`,
    `const totp = ${build};\ntotp.generate(); use(totp);`,
    `export const totp = ${build};\ntotp.generate();`,
    `const totp = ${build};\ntotp.generate();\nmodule.exports = { totp };`,
    `let totp = ${build};\ntotp.generate();`,
    `const totp = ${build};\ntotp.generate?.();`,
    `const totp = ${build};\ntotp.generate.call(other);`,
    `const totp = ok ? ${build} : other;\ntotp.generate();`,
    `const totp = ${build};\nconst { secret } = totp;\ntotp.generate();`,
    `use(${build});`
  ]) {
    const result = read(head + source, 'a.ts');
    assert.deepEqual(result.operations, [], source);
    assert.deepEqual(warned(result), ['otpauth'], source);
  }
});

test('the hash is never assumed', async () => {
  const known = [["algorithm: 'SHA256', secret", 'SHA-256'], ['algorithm: NAME, secret', 'SHA-256'],
    ['secret', 'SHA-1'], ['secret, algorithm: undefined', 'SHA-1']];
  const unread = ['secret, algorithm: name', "secret, algorithm: 'SHA3-256'", "secret, algorithm: 'SHA224'",
    'secret, ...options', "secret, ['algorithm']: 'SHA1'", "secret, algorithm: 'SHA1', algorithm: 'SHA256'",
    "secret, get algorithm() { return 'SHA1'; }", 'secret, get hmac() { return mine; }', 'secret, hmac: undefined, hmac: mine',
    'secret, [name]: mine', '__proto__: base, secret'];
  const custom = "secret, algorithm: 'SHA1', hmac: mine";
  const opaque = new Set(unread.slice(3));
  const unknown = new Set([custom, 'secret, ...options', "secret, ['algorithm']: 'SHA1'", ...unread.slice(-4)]);
  const all = [...known, ...unread.map(options => [options, undefined]), [custom, undefined]];
  const sources = Object.fromEntries(all.map(([options], index) => ['f' + index + '.cjs',
    `${head}const NAME = 'SHA256';\nnew TOTP({ ${options} }).generate();`]));
  sources['static.cjs'] = head + 'TOTP.generate();\nTOTP.generate(options);\nTOTP.validate({ ...options });\nTOTP.generate(...list);';
  const report = await scanned(sources);
  all.forEach(([options, hash], index) => {
    const { operations, reason } = of(report, 'f' + index + '.cjs');
    assert.equal(operations.length, 1, options);
    assert.equal(operations[0].algorithm, unknown.has(options) ? null : 'HMAC', options);
    assert.equal(operations[0].parameters?.configuredHash, hash, options);
    assert.equal('possibleAlgorithms' in operations[0], false, options);
    assert.equal(reason, opaque.has(options) ? 'crypto-library-unsupported' : undefined, options);
  });
  assert.deepEqual(of(report, 'static.cjs').operations.map(item => [item.algorithm, item.parameters]),
    [['HMAC', undefined], [null, undefined], [null, undefined], [null, undefined]]);
  const unverified = await scanned({ 'a.cjs': `${head}TOTP.generate({ secret, hmac });` }, null);
  assert.equal(unverified.operations[0].algorithm, null);
  assert.equal('possibleAlgorithms' in unverified.operations[0], false);
});

const random = ['Secret', 'randomness'];

test('secrets are auxiliary randomness, key imports or a warning', () => {
  const top = "const { Secret, TOTP, HOTP, URI } = require('otpauth');\n";
  for (const [source, operations, auxiliary, warnings] of [
    ['new Secret();', [], [random], []],
    ['new Secret({ size: 32 });', [], [random], []],
    ['new Secret({ buffer: undefined });', [], [random], []],
    ['new TOTP();', [], [['TOTP', 'randomness']], []],
    ['new HOTP({ digits: 8 });', [], [['HOTP', 'randomness']], []],
    ['new TOTP().generate();', [['TOTP.generate', 'HMAC']], [['TOTP', 'randomness']], []],
    ['new TOTP({ secret });', [], [], []],
    ['new Secret({ buffer });', [['Secret', null]], [], []],
    ["Secret.fromBase32(a); Secret.fromHex(a); Secret.fromUTF8(a); Secret.fromLatin1(a);",
      ['Base32', 'Hex', 'UTF8', 'Latin1'].map(name => ['Secret.from' + name, null]), [], []],
    ['const parsed = URI.parse(u);', [['URI.parse', null]], [], []],
    ['URI.stringify(t); TOTP.counter(); TOTP.remaining();', [], [], []],
    ['new Secret(options);', [], [], ['otpauth']],
    ['new TOTP(options);', [], [], ['otpauth']],
    ['URI.parse(u).validate({ token });', [['URI.parse', null]], [], ['otpauth']],
    ['const t = URI.parse(u); t.generate();', [['URI.parse', null]], [], ['otpauth']],
    ['use(URI.parse(u));', [['URI.parse', null]], [], ['otpauth']],
    ['Secret();', [], [], ['otpauth']],
    ['new URI();', [], [], ['otpauth']],
    ['TOTP.other();', [], [], ['otpauth']]
  ]) {
    const result = read(top + source);
    assert.deepEqual([found(result), aux(result), warned(result)], [operations, auxiliary, warnings], source);
  }
  const limited = analyzeSource('a.cjs', top + 'new Secret(); new Secret();', undefined, 2000, 32, 1);
  assert.deepEqual([limited.auxiliaryOperations.length, limited.auxiliaryOperationsTruncated], [1, true]);
});

test('same names that are not the library are not findings', () => {
  for (const source of ['function md5(a) { return a; } md5(x);', 'const TOTP = { generate() {} }; TOTP.generate();',
    'function run(crypt) { return crypt(a, b); }', "const require = load; require('apache-md5')(a);",
    "// require('otpauth').TOTP.generate()\nconst t = \"require('apache-md5')(a)\";"]) {
    const result = read(source);
    assert.deepEqual([result.operations, result.auxiliaryOperations, warned(result)], [[], [], []], source);
  }
  for (const source of ["const f = require('apache-md5'); f.other(a);", "const f = require('apache-md5'); use(f);",
    "const f = require('unix-crypt-td-js'); new f(a);", "const f = require('apache-md5'); f(a); f.x = 1;",
    "const o = require('otpauth'); new o.Secret(); o.TOTP = x;"]) {
    const result = read(source);
    assert.deepEqual([result.operations, result.auxiliaryOperations, warned(result).length], [[], [], 1], source);
  }
});

const mixed = `const { Secret, TOTP } = require('otpauth');
new Secret();
new TOTP({ secret }).generate();
Secret.fromHex(a);
require('apache-md5')(a);
`;

test('without a lockfile nothing is confirmed and no auxiliary is listed', async () => {
  const report = await scanned({ 'a.cjs': mixed }, null);
  assert.deepEqual(report.operations.map(item => [item.algorithm, item.libraryVersion.status]),
    [[null, 'unverified'], [null, 'unverified'], [null, 'unverified']]);
  assert.deepEqual(report.auxiliaryOperations, []);
  assert.deepEqual(report.semanticSkipped.map(item => [item.reason, item.libraries]),
    [['crypto-library-version-unverified', ['apache-md5', 'otpauth']]]);
});

test('versions outside the intervals report only the warning', async () => {
  for (const [library, version, source] of [['otpauth', '9.3.0', "const { Secret } = require('otpauth'); new Secret(); Secret.fromHex(a);"],
    ['apache-md5', '1.1.7', "require('apache-md5')(a);"], ['unix-crypt-td-js', '1.1.3', "require('unix-crypt-td-js')(a, b);"]]) {
    const report = await scanned({ 'a.cjs': source }, installed([library, version]));
    assert.deepEqual([report.operations, report.auxiliaryOperations], [[], []], library);
    assert.deepEqual(report.semanticSkipped.map(item => [item.reason, item.libraries]),
      [['crypto-library-unsupported', [library]]], library);
  }
  const older = await scanned({ 'a.cjs': mixed }, installed(['otpauth', '9.0.2'], ['apache-md5', '1.1.8']));
  assert.equal(older.operations.length, 3);
  assert.equal(older.auxiliaryOperations.length, 1);
});

test('each call is in one place through API, restricted scan, CLI, summary and CBOM', async () => {
  await project({ 'a.cjs': mixed + "require('unix-crypt-td-js')(a, b);\nnew TOTP({ secret, algorithm: 'SHA256' }).validate(t);\n",
    'package.json': manifest, 'package-lock.json': lock }, async root => {
    const full = await scan(root);
    const restricted = await scanRestricted(await openScope(root));
    const places = [...full.operations, ...full.auxiliaryOperations].map(item => item.line + ':' + item.column);
    assert.equal(new Set(places).size, places.length);
    assert.equal(places.length, 6);
    assert.deepEqual(full.semanticSkipped, []);
    assert.deepEqual(full.auxiliaryOperations.map(({ library, method, category }) => [library, method, category]),
      [['otpauth', 'Secret', 'randomness']]);
    const summary = summarizeRestrictedScan(restricted);
    assert.equal(summary.status, 'available');
    assert.deepEqual([summary.counts.staticOperations, summary.counts.auxiliaryOperations], [5, 1]);
    assert.equal(validateScanSummary(summary), summary);
    const forged = { ...restricted, auxiliaryOperations: [{ ...restricted.auxiliaryOperations[0], category: 'identifier' }] };
    assert.notEqual(summarizeRestrictedScan(forged).status, 'available');

    const run = spawnSync(process.execPath, [cli, 'scan', root], { encoding: 'utf8', timeout: 30000 });
    assert.equal(run.status, 0, run.stderr || run.stdout);
    const report = JSON.parse(run.stdout);
    const brief = list => list.map(item => [item.method, item.algorithm, item.line, item.column]);
    assert.deepEqual(brief(report.operations), brief(full.operations));
    assert.deepEqual(report.auxiliaryOperations, full.auxiliaryOperations);
    const path = join(root, 'report.json.txt');
    await writeFile(path, run.stdout);
    const exported = spawnSync(process.execPath, [cli, 'cbom', path], { encoding: 'utf8', timeout: 30000 });
    assert.match(exported.stdout, /SHA-256/);
    assert.deepEqual(toCbom(report).components.map(component => component.name).sort(), ['DES', 'HMAC', 'HMAC', 'MD5']);
  });
});
