import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const binary = resolve(process.argv[2] ?? '');
const source = fileURLToPath(new URL('../.semgrep.yml', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'cb-opengrep-fixture-'));
const expected = [
  'cryptobridge-shell-command', 'cryptobridge-dynamic-code',
  'cryptobridge-prototype-write', 'cryptobridge-disabled-tls-validation',
  'cryptobridge-insecure-randomness', 'cryptobridge-dynamic-regexp'
].sort();
const positive = [
  'exec(command);',
  'eval(value);',
  'obj.__proto__ = value;',
  'const options = { rejectUnauthorized: false };',
  'Math.random();',
  'new RegExp(pattern);'
].join('\n');
const negative = [
  'exec("echo fixture");',
  'const value = JSON.parse(input);',
  'obj.value = value;',
  'const options = { rejectUnauthorized: true };',
  'crypto.getRandomValues(bytes);',
  'new RegExp("fixture");'
].join('\n');

try {
  const config = join(dir, 'rules.yml');
  writeFileSync(config, readFileSync(source));
  const environment = { PATH: '/usr/bin:/bin', HOME: dir, TMPDIR: dir, LANG: 'C.UTF-8' };
  const run = args => {
    const result = spawnSync(binary, args, {
      cwd: dir, env: environment, encoding: 'utf8', timeout: 120000, maxBuffer: 8 * 1024 * 1024
    });
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    return result;
  };
  const version = run(['--version']);
  assert.equal(version.status, 0);
  assert.match(version.stdout, /\b2\.2\.0\b/);
  const findings = (name, contents, exit) => {
    mkdirSync(join(dir, name));
    for (const ext of ['js', 'ts']) writeFileSync(join(dir, name, 'fixture.' + ext), contents + '\n');
    const result = run(['scan', '--config', config, '--no-git-ignore', '--no-rewrite-rule-ids', '--json', '--error', '--strict', join(dir, name)]);
    assert.equal(result.status, exit, 'Unexpected scan status: ' + result.stderr.slice(0, 1500));
    const report = JSON.parse(result.stdout);
    assert.ok(Array.isArray(report.errors) && report.errors.length === 0, 'Scanner reported errors');
    assert.ok(Array.isArray(report.results));
    const grouped = {};
    for (const ext of ['js', 'ts']) {
      grouped[ext] = report.results.filter(item => item.path.endsWith('/fixture.' + ext) || item.path === 'fixture.' + ext)
        .map(item => expected.find(id => item.check_id === id || item.check_id.endsWith('.' + id)) ?? item.check_id).sort();
    }
    assert.equal(report.results.length, grouped.js.length + grouped.ts.length);
    return grouped;
  };
  const detected = findings('positive', positive, 1);
  const clean = findings('negative', negative, 0);
  for (const ext of ['js', 'ts']) {
    assert.deepEqual(detected[ext], expected);
    assert.deepEqual(clean[ext], []);
  }
  const variants = [
    ['shell-execsync', 'execSync(command);', 'cryptobridge-shell-command'],
    ['shell-member', 'cp.execSync(command);', 'cryptobridge-shell-command'],
    ['shell-spawn', 'spawn(command, args, { shell: true });', 'cryptobridge-shell-command'],
    ['shell-spawnsync', 'spawnSync(command, args, { shell: true });', 'cryptobridge-shell-command'],
    ['shell-file', 'execFile(command, args, { shell: true }, callback);', 'cryptobridge-shell-command'],
    ['shell-filesync', 'execFileSync(command, args, { shell: true });', 'cryptobridge-shell-command'],
    ['code-function', 'new Function(source);', 'cryptobridge-dynamic-code'],
    ['code-vm-this', 'vm.runInThisContext(source);', 'cryptobridge-dynamic-code'],
    ['code-vm-new', 'vm.runInNewContext(source);', 'cryptobridge-dynamic-code'],
    ['prototype-bracket', 'obj["__proto__"] = value;', 'cryptobridge-prototype-write'],
    ['prototype-member', 'obj.__proto__.key = value;', 'cryptobridge-prototype-write'],
    ['prototype-constructor', 'obj.constructor.prototype[key] = value;', 'cryptobridge-prototype-write'],
    ['tls-env', 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = value;', 'cryptobridge-disabled-tls-validation'],
    ['regexp-call', 'RegExp(pattern);', 'cryptobridge-dynamic-regexp'],
    ['literal-execsync', 'execSync("fixture");', null],
    ['literal-member', 'cp.execSync("fixture");', null],
    ['shell-false', 'spawn(command, args, { shell: false });', null],
    ['safe-file', 'execFile(command, args);', null],
    ['ordinary-function', 'function fixture(value) { return value; }', null],
    ['prototype-read', 'const value = obj.__proto__;', null],
    ['tls-true', 'const options = { rejectUnauthorized: true };', null],
    ['safe-random', 'crypto.getRandomValues(bytes);', null],
    ['literal-regexp', 'RegExp("fixture");', null]
  ];
  const variantDir = join(dir, 'variants');
  mkdirSync(variantDir);
  const expectedVariants = new Map();
  for (const [name, content, id] of variants) {
    for (const ext of ['js', 'ts']) {
      const file = name + '.' + ext;
      writeFileSync(join(variantDir, file), content + '\n');
      expectedVariants.set(file, id);
    }
  }
  const variantResult = run(['scan', '--config', config, '--no-git-ignore', '--no-rewrite-rule-ids',
    '--json', '--error', '--strict', variantDir]);
  assert.equal(variantResult.status, 1, 'Unexpected variant scan status: ' + variantResult.stderr.slice(0, 1500));
  const variantReport = JSON.parse(variantResult.stdout);
  assert.deepEqual(variantReport.errors, []);
  assert.ok(Array.isArray(variantReport.results));
  const observed = new Map([...expectedVariants.keys()].map(file => [file, new Set()]));
  for (const result of variantReport.results) {
    const file = result.path.split('/').at(-1);
    assert.ok(observed.has(file), 'Unexpected variant result file');
    observed.get(file).add(result.check_id);
  }
  const variantCases = [...expectedVariants].map(([file, id]) => {
    const expectedIds = id ? [id] : [];
    const actualIds = [...observed.get(file)].sort();
    return { file, expected: expectedIds, actual: actualIds,
      passed: JSON.stringify(expectedIds) === JSON.stringify(actualIds) };
  });
  console.log(JSON.stringify({ variantCases, total: variantCases.length,
    passed: variantCases.filter(item => item.passed).length }, null, 2));
  assert.ok(variantCases.every(item => item.passed), 'Variant coverage differs from declared project rule expectations');
  console.log(JSON.stringify({
    scanner: 'Opengrep', version: version.stdout.trim(), detected, clean,
    scope: 'synthetic JS/TS fixtures and six project rules with variant cases only',
    replacementAuthorized: false, fullRuleParityVerified: false, binaryDependencyInventoryVerified: false
  }, null, 2));
} finally {
  rmSync(dir, { recursive: true, force: true });
}
