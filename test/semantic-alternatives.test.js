import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { evaluate } from '../packages/policy/index.js';
import { blockedOperations } from '../packages/policy/custom.js';
import { migrationWorklist } from '../packages/migration/evidence.js';
import { compareReports } from '../packages/reports/diff.js';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';

const header = "import { createHash } from 'node:crypto';\n";
const branches = "let name = 'sha1'; if (flag) name = 'md5'; else name = 'sha256';";
const active = { version: 'test', statuses: { MD5: 'blocked', 'SHA-256': 'verify-context' } };

function operations(source) {
  const result = analyzeSource('app.js', header + source);
  assert.equal(result.status, 'parsed');
  return result.operations;
}

function evidence(operation) {
  return [operation.algorithm, operation.possibleAlgorithms, operation.possibleAlgorithmsIncomplete];
}

test('keeps possible families separate from a resolved algorithm and preserves const snapshots', () => {
  const result = operations(branches + "const snapshot = name; createHash(name); name = 'sha512'; createHash(name); createHash(snapshot);");
  assert.deepEqual(result.map(evidence), [
    [null, ['MD5', 'SHA-256'], false],
    ['SHA-512', undefined, undefined],
    [null, ['MD5', 'SHA-256'], false]
  ]);
});

test('retains known branch evidence alongside dynamic or unrecognized alternatives', () => {
  for (const value of ['process.env.HASH', "'unrecognized'", "'secret-do-not-export'"]) {
    const [operation] = operations("let name; if (flag) name = 'md5'; else name = " + value + "; createHash(name);");
    assert.deepEqual(evidence(operation), [null, ['MD5'], true]);
    assert.ok(!JSON.stringify(operation).includes('secret-do-not-export'));
  }
  const [unknown] = operations("let name; if (flag) name = 'unrecognized'; else name = process.env.HASH; createHash(name);");
  assert.deepEqual(evidence(unknown), [null, undefined, undefined]);
});

test('retains divergent field candidates across validated aliases, without affecting other fields', () => {
  const result = operations([
    "const config = { name: 'sha1', other: 'sha384' };",
    "const a = config; const b = config;",
    "if (flag) a.name = 'md5'; else b['name'] = 'sha256';",
    "createHash(config.name); createHash(a.other);",
    "const snapshot = b.name; a.name = 'sha512';",
    "createHash(config.name); createHash(snapshot);"
  ].join('\n'));
  assert.deepEqual(result.map(evidence), [
    [null, ['MD5', 'SHA-256'], false],
    ['SHA-384', undefined, undefined],
    ['SHA-512', undefined, undefined],
    [null, ['MD5', 'SHA-256'], false]
  ]);
});

test('does not turn divergent values in the same family or unsupported branches into certainty', () => {
  const [sameFamily] = operations("let name; if (flag) name = 'sha256'; else name = 'SHA-256'; createHash(name);");
  assert.deepEqual(evidence(sameFamily), [null, ['SHA-256'], false]);
  const [unsupported] = operations("let name = 'sha1'; if (flag) name = 'md5'; createHash(name);");
  assert.deepEqual(evidence(unsupported), [null, undefined, undefined]);
});

test('evaluates candidate policies separately and preserves uncertainty in report consumers', () => {
  const [operation] = evaluate(operations(branches + "createHash(name);"), active);
  assert.equal(operation.status, 'unknown');
  assert.deepEqual(operation.possibleAlgorithmStatuses, [
    { algorithm: 'MD5', status: 'blocked' },
    { algorithm: 'SHA-256', status: 'verify-context' }
  ]);
  assert.deepEqual(blockedOperations([operation]), []);
  const report = { schemaVersion: '1.1', policyVersion: active.version, findings: [], operations: [operation] };
  const work = migrationWorklist(report).operations[0];
  assert.equal(work.priority, 'investigate');
  assert.deepEqual(work.possibleAlgorithms, ['MD5', 'SHA-256']);
  assert.equal(work.approvalRequired, true);
  const bom = toCbom(report);
  assert.deepEqual(bom.components, []);
  assert.equal(bom.properties.find(item => item.name === 'cryptobridge:unresolved-operations').value, '1');
  assert.deepEqual(JSON.parse(bom.properties.find(item => item.name === 'cryptobridge:possible-algorithm-counts').value), { MD5: 1, 'SHA-256': 1 });
  assert.match(toCbomXml(report), /cryptobridge:possible-algorithm-counts/);
  const changed = { ...report, operations: [{ ...operation, possibleAlgorithms: ['SHA-256'], possibleAlgorithmsIncomplete: true }] };
  const diff = compareReports(report, changed);
  assert.equal(diff.operationChanges.length, 2);
  assert.ok(diff.operationChanges.every(item => item.algorithm === null));
  assert.ok(diff.operationChanges.some(item => item.current === 1 && item.possibleAlgorithmsIncomplete));
});

test('check requests review for possible blocked algorithms and preserves definite blocking', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-alternatives-'));
  try {
    await writeFile(join(root, 'package.json'), '{"type":"module"}');
    const policyPath = join(root, 'policy.json');
    await writeFile(policyPath, JSON.stringify(active));
    const path = join(root, 'app.js');
    const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
    const check = () => spawnSync(process.execPath, [cli, 'check', root, '--policy', policyPath], { encoding: 'utf8' });
    await writeFile(path, header + branches + "createHash(name);");
    const uncertain = check();
    assert.equal(uncertain.status, 2, uncertain.stderr);
    const report = JSON.parse(uncertain.stdout);
    assert.equal(report.blockedOperations.length, 0);
    assert.equal(report.possibleBlockedOperations.length, 1);
    await writeFile(path, header + "createHash('md5');");
    const definite = check();
    assert.equal(definite.status, 1, definite.stderr);
    assert.equal(JSON.parse(definite.stdout).blockedOperations.length, 1);
    await writeFile(path, header + "createHash('sha256');");
    assert.equal(check().status, 0);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('propagates one varying snapshot through concatenation and template literals', () => {
  const result = operations([
    "let suffix; if (flag) suffix = '256'; else suffix = '512';",
    "const saved = suffix;",
    "createHash('sha' + saved);",
    "createHash(`SHA-${saved}`);",
    "const prefix = 'sha'; createHash(prefix + saved);",
    "suffix = '384'; createHash('sha' + saved);"
  ].join('\n'));
  assert.deepEqual(result.map(evidence), Array.from({ length: 4 }, () =>
    [null, ['SHA-256', 'SHA-512'], false]));
});

test('propagates varying prefixes and preserves partial alternatives', () => {
  const result = operations([
    "let prefix; if (flag) prefix = 'sha'; else prefix = process.env.PREFIX;",
    "const saved = prefix;",
    "createHash(saved + '256');",
    "createHash(`${saved}512`);"
  ].join('\n'));
  assert.deepEqual(result.map(evidence), [
    [null, ['SHA-256'], true],
    [null, ['SHA-512'], true]
  ]);
});

test('does not invent a cross product of two varying values', () => {
  const result = operations([
    "let prefix; if (flag) prefix = 'sha'; else prefix = 'md';",
    "let suffix; if (flag) suffix = '256'; else suffix = '5';",
    "const a = prefix; const b = suffix;",
    "createHash(a + b);",
    "createHash(`${a}${b}`);"
  ].join('\n'));
  assert.deepEqual(result.map(evidence), Array.from({ length: 2 }, () =>
    [null, undefined, undefined]));
});

test('preserves string length and uncertainty limits in compositions', () => {
  const result = operations([
    "let suffix; if (flag) suffix = '256'; else suffix = '" + 'x'.repeat(128) + "';",
    "const saved = suffix;",
    "createHash('sha' + saved);",
    "createHash('sha' + '384');",
    "createHash('" + 'x'.repeat(129) + "' + saved);"
  ].join('\n'));
  assert.deepEqual(result.map(evidence), [
    [null, ['SHA-256'], true],
    ['SHA-384', undefined, undefined],
    [null, undefined, undefined]
  ]);
});
