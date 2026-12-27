import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));

function run(...args) {
  const result = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 30000 });
  if (result.error) throw result.error;
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

const utf8 = text => Buffer.from(text, 'utf8');
const utf8Bom = text => Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), utf8(text)]);
const utf16le = text => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf16le')]);
const utf16be = text => Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(text, 'utf16le').swap16()]);

const policyText = JSON.stringify({ version: 'encoding-1', statuses: { MD5: 'blocked' } });

async function workspace(body) {
  const temp = await mkdtemp(join(tmpdir(), 'cryptobridge-input-'));
  try {
    const project = join(temp, 'project');
    await mkdir(project);
    await writeFile(join(project, 'package.json'), '{}');
    await writeFile(join(project, 'auth.js'), "import { createHash } from 'node:crypto'; createHash('md5');");
    await body({
      temp,
      project,
      async file(name, bytes) {
        const path = join(temp, name);
        await writeFile(path, bytes);
        return path;
      },
      check: policy => run('check', project, '--policy', policy)
    });
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}

function rejectedPolicy(result) {
  assert.equal(result.code, 3, result.stderr);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /policy input failed/);
}

function rejectedReport(result) {
  assert.equal(result.code, 2, result.stderr);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /report input failed/);
  assert.match(result.stderr, /JSON.*UTF-8 or UTF-16 with a byte order mark/);
}

test('check reads the same policy in UTF-8 and BOM-marked UTF encodings', () => workspace(async ({ file, check }) => {
  const results = [];
  for (const [name, encode] of Object.entries({ utf8, utf8Bom, utf16le, utf16be })) {
    const result = check(await file(name + '.json', encode(policyText)));
    assert.equal(result.code, 1, name + ': ' + result.stderr);
    const report = JSON.parse(result.stdout);
    results.push({ blocked: report.blockedOperations, sha256: report.policySha256 });
  }
  assert.equal(results[0].blocked.length, 1);
  for (const result of results.slice(1)) assert.deepEqual(result, results[0]);
}));

test('the policy digest without a BOM stays the SHA-256 of the file bytes', () => workspace(async ({ file, check }) => {
  const plain = utf8(JSON.stringify(JSON.parse(policyText), null, 2) + '\r\n');
  const accepted = check(await file('plain.json', plain));
  assert.equal(accepted.code, 1, accepted.stderr);
  assert.equal(JSON.parse(accepted.stdout).policySha256, createHash('sha256').update(plain).digest('hex'));
}));

test('cbom and diff read BOM-marked UTF-16 reports like UTF-8', () => workspace(async ({ file, project }) => {
  const before = run('scan', project);
  assert.equal(before.code, 0, before.stderr);
  await writeFile(join(project, 'other.js'), "import { createHash } from 'node:crypto'; createHash('sha256');");
  const after = run('scan', project);
  assert.equal(after.code, 0, after.stderr);
  const expected = {};
  for (const [name, encode] of Object.entries({ utf8, utf16le, utf16be })) {
    const first = await file(name + '-before.json', encode(before.stdout));
    const second = await file(name + '-after.json', encode(after.stdout));
    const results = { cbom: run('cbom', first), diff: run('diff', first, second) };
    if (name === 'utf8') Object.assign(expected, results);
    for (const command of ['cbom', 'diff']) {
      assert.equal(results[command].code, expected[command].code, name + ' ' + command + ': ' + results[command].stderr);
      assert.equal(results[command].stdout, expected[command].stdout, name + ' ' + command);
    }
  }
  assert.equal(expected.cbom.code, 0, expected.cbom.stderr);
  assert.ok(JSON.parse(expected.diff.stdout).operationChanges.length);
}));

function damaged(text, loneSurrogateText) {
  return {
    'two UTF-8 BOMs': utf8Bom('\uFEFF' + text),
    'two UTF-16LE BOMs': utf16le('\uFEFF' + text),
    'two UTF-16BE BOMs': utf16be('\uFEFF' + text),
    'odd UTF-16LE length': Buffer.concat([utf16le(text), Buffer.from([0x20])]),
    'odd UTF-16BE length': Buffer.concat([utf16be(text), Buffer.from([0x20])]),
    'UTF-16LE lone surrogate': utf16le(loneSurrogateText),
    'UTF-16BE lone surrogate': utf16be(loneSurrogateText),
    'UTF-16LE without BOM': Buffer.from(text, 'utf16le'),
    'UTF-16BE without BOM': Buffer.from(text, 'utf16le').swap16()
  };
}

test('damaged or unmarked encodings are rejected for policies and reports', () => workspace(async ({ file, check, project }) => {
  for (const [name, bytes] of Object.entries(damaged(policyText,
    '{"version":"\uD800","statuses":{}}'))) {
    const result = check(await file('policy.json', bytes));
    assert.equal(result.code, 3, name + ': ' + result.stderr);
    rejectedPolicy(result);
  }
  const scan = run('scan', project);
  assert.equal(scan.code, 0, scan.stderr);
  const good = await file('good.json', scan.stdout);
  const report = JSON.stringify(JSON.parse(scan.stdout));
  for (const [name, bytes] of Object.entries(damaged(report, report.replace('{', '{"note":"\uD800",')))) {
    const bad = await file('bad.json', bytes);
    for (const result of [run('cbom', bad), run('diff', bad, good), run('diff', good, bad)]) {
      assert.equal(result.code, 2, name + ': ' + result.stderr);
      rejectedReport(result);
    }
  }
}));

test('the policy byte limit applies to the encoded file', () => workspace(async ({ file, check }) => {
  const padded = policyText + ' '.repeat(40000);
  const within = check(await file('within.json', utf8(padded)));
  assert.equal(within.code, 1, within.stderr);
  for (const encode of [utf16le, utf16be]) {
    const bytes = encode(padded);
    assert.ok(bytes.length > 64 * 1024);
    rejectedPolicy(check(await file('large.json', bytes)));
  }
}));

test('unknown algorithm families are named with a safe suggestion', () => workspace(async ({ file, check }) => {
  const reject = async statuses => {
    const result = check(await file('policy.json', JSON.stringify({ version: 't', statuses })));
    rejectedPolicy(result);
    return result.stderr;
  };
  for (const [typo, known] of [['MD-5', 'MD5'], ['SHA1', 'SHA-1'], ['sha256', 'SHA-256']]) {
    const stderr = await reject({ [typo]: 'blocked' });
    assert.ok(stderr.includes('"' + typo + '"'), stderr);
    assert.ok(stderr.includes('Did you mean "' + known + '"?'), stderr);
    assert.ok(stderr.includes('Provide a readable policy JSON'), stderr);
  }
  const stderr = await reject({ Whirlpool: 'blocked' });
  assert.ok(stderr.includes('"Whirlpool"'), stderr);
  assert.doesNotMatch(stderr, /Did you mean/);
}));

test('invalid statuses name the family and the allowed list, never the value', () => workspace(async ({ file, check }) => {
  const result = check(await file('policy.json',
    JSON.stringify({ version: 't', statuses: { MD5: 'SECRETVALUE' } })));
  rejectedPolicy(result);
  assert.ok(result.stderr.includes('"MD5"'), result.stderr);
  assert.ok(result.stderr.includes('review, verify-context, blocked'), result.stderr);
  assert.doesNotMatch(result.stderr, /SECRETVALUE/);
}));

test('policy diagnostics never echo unsafe names, content or paths', () => workspace(async ({ temp, file, check }) => {
  const reject = async (text, hidden) => {
    const result = check(await file('private-policy.json', text));
    rejectedPolicy(result);
    for (const value of [...hidden, temp, 'private-policy']) {
      assert.ok(!result.stderr.includes(value), JSON.stringify(result.stderr));
    }
    return result.stderr;
  };
  for (const [name, hidden] of [
    ['\u001b[31mzzescape', ['\u001b', 'zzescape']],
    ['zzline\nzzbreak', ['zzline', 'zzbreak']],
    ['z'.repeat(65), ['z'.repeat(65)]],
    ['__proto__', ['__proto__']]
  ]) {
    const stderr = await reject('{"version":"t","statuses":{' + JSON.stringify(name) + ':"blocked"}}', hidden);
    assert.match(stderr, /Unknown algorithm family/);
  }
  assert.match(await reject('{"version":"t",SECRETCONTENT}', ['SECRETCONTENT']), /not valid JSON/);
  assert.match(await reject('{"SECRETFIELD":"SECRETCONTENT"}', ['SECRETFIELD', 'SECRETCONTENT']),
    /Invalid policy document/);
}));

test('policy diagnostics describe the other validation failures with fixed text', () => workspace(async ({ file, check }) => {
  const base = { version: 't', statuses: {} };
  const rule = { algorithm: 'MD5', purpose: 'hash', status: 'blocked' };
  for (const [input, expected] of [
    [{ ...base, families: ['MD5'] }, /"families"/],
    [{ ...base, risks: { MD5: 'SECRETVALUE' } }, /"risks"/],
    [{ ...base, rules: [{ ...rule, purpose: 'SECRETVALUE' }] }, /"rules"/],
    [{ ...base, rules: [rule, rule] }, /Duplicate rule/],
    [{ ...base, rules: Array(257).fill(rule) }, /limit/i],
    [{ ...base, parameterRules: [{ algorithm: 'SECRETVALUE' }] }, /"parameterRules"/],
    ['{"version":"t","version":"t","statuses":{}}', /Duplicate property/]
  ]) {
    const result = check(await file('policy.json', typeof input === 'string' ? input : JSON.stringify(input)));
    rejectedPolicy(result);
    assert.match(result.stderr, expected);
    assert.doesNotMatch(result.stderr, /SECRETVALUE/);
  }
}));

test('invalid reports get a fixed encoding hint without content or paths', () => workspace(async ({ temp, file }) => {
  const bad = await file('private-report.json', 'SECRETCONTENT');
  for (const result of [run('cbom', bad), run('diff', bad, bad)]) {
    rejectedReport(result);
    for (const value of ['SECRETCONTENT', 'private-report', temp]) {
      assert.ok(!result.stderr.includes(value), result.stderr);
    }
  }
}));
