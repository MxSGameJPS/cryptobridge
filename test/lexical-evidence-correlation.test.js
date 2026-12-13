import { generateKeyPairSync } from 'node:crypto';
import { toCbomXml } from '../packages/reports/cbom-xml.js';
import { toCbom } from '../packages/reports/cbom.js';
import { coverageEvidence } from '../packages/core/coverage-evidence.js';
import { compareReports } from '../packages/reports/diff.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { scan } from '../packages/scanner/index.js';
import { unmatchedLexicalFindings } from '../packages/scanner/evidence.js';
import { summarizePolicyCheck } from '../packages/agents/policy-check.js';
import { migrationWorklist } from '../packages/migration/evidence.js';

const operation = { file: 'a.js', line: 2, column: 1, algorithm: 'MD5', confidence: 'static-call' };
const finding = { ...operation, confidence: 'lexical', context: 'string', fileRole: 'source' };

test('lexical correlation requires a matching file, line and definite static family', () => {
  const others = [
    { ...finding, file: 'b.js' },
    { ...finding, line: 3 },
    { ...finding, context: 'comment' },
    { ...finding, fileRole: 'declaration' },
    { ...finding, line: undefined },
    { algorithm: 'MD5' },
    { ...finding, algorithm: 'SHA-1' }
  ];
  assert.deepEqual(unmatchedLexicalFindings([finding, ...others], [operation]), others);
  for (const candidate of [
    { ...operation, algorithm: null, possibleAlgorithms: ['MD5'] },
    { ...operation, confidence: 'lexical' },
    { ...operation, line: undefined }
  ]) assert.deepEqual(unmatchedLexicalFindings([finding], [candidate]), [finding]);
});

test('migration retains independent lexical contexts for already observed families', () => {
  const result = migrationWorklist({
    operations: [{ ...operation, purpose: 'hash', library: 'node:crypto', method: 'createHash' }],
    findings: [finding, { ...finding, file: 'ui.js' }, { ...finding, context: 'comment' },
      { ...finding, file: 'test/a.js', fileRole: 'test' }]
  });
  assert.deepEqual(result.lexicalOnly, ['MD5']);
  assert.equal(result.lexicalContexts.reduce((count, item) => count + item.count, 0), 3);
  assert.ok(result.lexicalContexts.some(item => item.context === 'comment' && item.count === 1));
  assert.ok(result.lexicalContexts.some(item => item.fileRole === 'test' && item.count === 1));
});

test('Guardian and migration preserve a same-line comment and an unrelated file indicator', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-lexical-sites-'));
  const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
  const run = promisify(execFile);
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'a.mjs'), "import { createHash } from 'node:crypto';\ncreateHash('md5'); // MD5\n");
    await writeFile(join(root, 'b.js'), "const label = 'MD5';");
    const expectedOperations = [['a.mjs', 2, 'MD5', 'static-call']];
    const expectedFindings = [
      ['a.mjs', 2, 13, 'MD5', 'string'],
      ['a.mjs', 2, 23, 'MD5', 'comment'],
      ['b.js', 1, 16, 'MD5', 'string']
    ];
    const operationProjection = report => report.operations.map(item =>
      [item.file, item.line, item.algorithm, item.confidence]);
    const findingProjection = report => report.findings.map(item =>
      [item.file, item.line, item.column, item.algorithm, item.context]);
    const direct = await scan(root);
    assert.deepEqual(operationProjection(direct), expectedOperations, 'direct scanner operations');
    assert.deepEqual(findingProjection(direct), expectedFindings, 'direct scanner lexical locations and contexts');
    assert.equal(unmatchedLexicalFindings(direct.findings, direct.operations).length, 2, 'direct scanner correlation');
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'lexical-correlation-test', statuses: {} }));
    let check;
    try {
      await run(process.execPath, [cli, 'check', root, '--policy', policy]);
      assert.fail('expected an inconclusive check');
    } catch (error) {
      assert.equal(error.code, 2, error.stderr || error.message);
      check = JSON.parse(error.stdout);
    }
    assert.deepEqual(operationProjection(check), expectedOperations, 'Guardian operations');
    assert.deepEqual(findingProjection(check), expectedFindings, 'Guardian lexical locations and contexts');
    assert.equal(unmatchedLexicalFindings(check.findings, check.operations).length, 2, 'Guardian report correlation');
    assert.equal(check.check.lexicalOnlyFindings, 2, JSON.stringify({
      findings: findingProjection(check), operations: operationProjection(check), check: check.check
    }));
    assert.equal(check.check.outcome, 'inconclusive');
    assert.equal(check.policyVersion, 'lexical-correlation-test');
    assert.equal(check.blockedOperations.length, 0);
    const plan = JSON.parse((await run(process.execPath, [cli, 'plan', root, '--policy', policy])).stdout);
    assert.equal(plan.worklist.lexicalContexts.reduce((count, item) => count + item.count, 0), 2);
    assert.deepEqual(plan.worklist.lexicalOnly, ['MD5']);
    assert.deepEqual(plan.findings, check.findings);
    assert.equal(plan.policySha256, check.policySha256);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});


test('report comparison distinguishes lexical contexts and source roles without counting line moves', () => {
  const report = findings => ({ schemaVersion: '1.1', findings, operations: [] });
  const before = report([finding, { ...finding, context: 'comment' }]);
  const after = report([{ ...finding, line: 10 }, { ...finding, context: 'comment', fileRole: 'test' }]);
  const changes = compareReports(before, after).lexicalChanges;
  assert.equal(changes.length, 2);
  assert.deepEqual(changes.map(item => [item.context, item.fileRole, item.change]).sort(), [
    ['comment', 'source', -1], ['comment', 'test', 1]
  ]);
  assert.deepEqual(compareReports(report([finding]), report([{ ...finding, context: 'identifier' }])).lexicalChanges.map(item => item.context).sort(), ['identifier', 'string']);
  const { context, fileRole, ...unknown } = finding;
  const invalid = { ...unknown, context: 'private-input', fileRole: 'unrecognized-role' };
  assert.deepEqual(compareReports(report([unknown]), report([invalid])).lexicalChanges, []);
});

test('report comparison warns about scanner changes and limitations even without changed counts', () => {
  const base = { schemaVersion: '1.1', scannerVersion: 'fixture-1', coverage: { truncated: false }, scopeExclusions: [], operations: [], findings: [] };
  assert.deepEqual(compareReports(base, { ...base, scopeExclusions: [{ reason: 'infrastructure' }] }).warnings, []);
  for (const extra of [
    { unsupportedFiles: [{ file: 'a.py' }] },
    { scopeExclusions: [{ reason: 'explicit' }] },
    { lexicalSkipped: [{ file: 'a.js' }] },
    { semanticSkipped: [{ file: 'a.js' }] },
    { coverage: { truncated: true } }
  ]) {
    const result = compareReports(base, { ...base, ...extra });
    assert.deepEqual(result.warnings, ['after report has incomplete or unknown coverage']);
    assert.deepEqual(result.operationChanges, []);
  }
  assert.deepEqual(compareReports(base, { ...base, scannerVersion: 'fixture-2' }).warnings, ['Scanner version differs between reports']);
});


test('configuration scope advisories remain separate from incomplete source coverage', () => {
  const base = { schemaVersion: '1.1', scannerVersion: 'fixture', coverage: { truncated: false }, scopeExclusions: [], operations: [], findings: [] };
  const configured = { ...base, unsupportedFiles: [{ file: 'package.json', kind: 'configuration' }] };
  const same = compareReports(configured, configured);
  assert.deepEqual(same.warnings, []);
  assert.deepEqual(same.scopeWarnings, [
    'before report includes configuration files without full semantic analysis',
    'after report includes configuration files without full semantic analysis'
  ]);
  const mixed = compareReports(base, { ...configured, unsupportedFiles: [...configured.unsupportedFiles, { file: 'app.vue', kind: 'source-format' }] });
  assert.deepEqual(mixed.warnings, ['after report has incomplete or unknown coverage']);
  assert.deepEqual(mixed.scopeWarnings, ['after report includes configuration files without full semantic analysis']);
  assert.deepEqual(compareReports(base, { ...configured, lexicalSkipped: [{ file: 'package.json' }] }).warnings, ['after report has incomplete or unknown coverage']);
});


test('coverage classification preserves analysis failures separately from limited scope', () => {
  const base = { schemaVersion: '1.1', coverage: { truncated: false }, skipped: [], semanticSkipped: [], lexicalSkipped: [], inventory: { warnings: [] }, findings: [], operations: [] };
  for (const [extra, incomplete, limited] of [
    [{}, false, false],
    [{ unsupportedFiles: [{ kind: 'configuration' }] }, false, true],
    [{ unsupportedFiles: [{ kind: 'source-format' }] }, false, true],
    [{ scopeExclusions: [{ reason: 'explicit' }] }, false, true],
    [{ scopeExclusions: [{ reason: 'infrastructure' }] }, false, false],
    [{ lexicalSkipped: [{ file: 'a.js' }] }, true, false],
    [{ semanticSkipped: [{ file: 'a.js' }] }, true, false],
    [{ coverage: { truncated: true } }, true, false],
    [{ inventory: { warnings: ['No root package.json'] } }, true, false]
  ]) {
    const report = { ...base, ...extra };
    const work = migrationWorklist(report);
    assert.equal(work.analysisIncomplete, incomplete);
    assert.equal(work.scopeLimited, limited);
    assert.equal(work.incomplete, incomplete || limited);
    const value = toCbom(report).properties.find(item => item.name === 'cryptobridge:coverage').value;
    assert.equal(value, incomplete ? 'incomplete or unknown' : limited ? 'partial: excluded or unsupported sources' : 'no reported read or parse errors');
  }
  assert.equal(coverageEvidence({ ...base, inventory: { warnings: ['No root package.json'] } }, { ignoreMissingRootManifest: true }).analysisIncomplete, false);
  assert.equal(coverageEvidence({ ...base, inventory: { warnings: ['No root package.json', 'other warning'] } }, { ignoreMissingRootManifest: true }).analysisIncomplete, true);
});


test('SPKI admission limits make report coverage incomplete even when all operations were inventoried', () => {
  const base = { schemaVersion: '1.1', coverage: { truncated: false }, scopeExclusions: [], skipped: [], semanticSkipped: [], lexicalSkipped: [], inventory: { warnings: [] }, findings: [], operations: [] };
  for (const resolver of [
    { publicSpkiContextLimitHits: 1, publicSpkiScanLimitHits: 0 },
    { publicSpkiContextLimitHits: 0, publicSpkiScanLimitHits: 1 },
    { publicSpkiContextLimitHits: -1 },
    { publicSpkiScanLimitHits: '0' },
    { publicSpkiContextLimitHits: null }
  ]) {
    const report = { ...base, coverage: { truncated: false, resolver } };
    assert.equal(coverageEvidence(report).publicSpkiLimited, true);
    assert.equal(migrationWorklist(report).analysisIncomplete, true);
    const properties = toCbom(report).properties;
    assert.equal(properties.find(item => item.name === 'cryptobridge:coverage').value, 'incomplete or unknown');
    assert.equal(properties.find(item => item.name === 'cryptobridge:analysis-limit').value, 'public-spki');
    assert.ok(toCbomXml(report).includes('public-spki'));
    assert.deepEqual(compareReports(base, report).warnings, [
      'after report has incomplete or unknown coverage',
      'after report reached a public SPKI analysis limit'
    ]);
  }
  for (const resolver of [{}, { publicSpkiContextLimitHits: 0, publicSpkiScanLimitHits: 0 }]) {
    const report = { ...base, coverage: { truncated: false, resolver } };
    assert.equal(coverageEvidence(report).analysisIncomplete, false);
    assert.equal(coverageEvidence(report).publicSpkiLimited, false);
    assert.deepEqual(compareReports(base, report).warnings, []);
    assert.ok(!toCbom(report).properties.some(item => item.name === 'cryptobridge:analysis-limit'));
  }
});

test('Guardian cannot clear exhausted SPKI attribution in either policy mode', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-spki-coverage-'));
  const run = promisify(execFile);
  const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
  const policy = join(root, 'policy.json');
  try {
    await writeFile(join(root, 'package.json'), JSON.stringify({ name: 'fixture', version: '1.0.0', type: 'module' }));
    await writeFile(policy, JSON.stringify({ version: 'spki-coverage-test', statuses: {} }));
    const { publicKey } = generateKeyPairSync('ed25519');
    const literal = JSON.stringify(publicKey.export({ format: 'pem', type: 'spki' }));
    await writeFile(join(root, 'keys.mjs'), "import { createPublicKey } from 'node:crypto';\n" +
      ("createPublicKey(" + literal + ");\n").repeat(65));
    const scenarios = [
      { command: 'check', flags: [], mode: 'strict' },
      { command: 'check', flags: ['--investigative'], mode: 'investigative' },
      { command: 'scan', flags: [] },
      { command: 'plan', flags: [] }
    ];
    for (const { command, flags, mode } of scenarios) {
      let report;
      try {
        await run(process.execPath, [cli, command, root, '--policy', policy, ...flags]);
        assert.fail('expected incomplete analysis');
      } catch (error) {
        assert.equal(error.code, 2, error.stderr || error.message);
        report = JSON.parse(error.stdout);
      }
      assert.equal(report.operations.length, 65);
      assert.equal(report.operations.filter(item => item.algorithm === null).length, 1);
      assert.equal(report.coverage.truncated, false);
      assert.equal(report.coverage.resolver.publicSpkiContextLimitHits, 1);
      if (command === 'check') {
        assert.equal(report.check.mode, mode);
        assert.equal(report.check.incomplete, true);
        assert.equal(report.check.outcome, 'inconclusive');
      }
      if (command === 'plan') assert.equal(report.worklist.analysisIncomplete, true);
    }
    await writeFile(join(root, 'keys.mjs'), "import { createPublicKey } from 'node:crypto';\n" +
      ("createPublicKey(" + literal + ");\n").repeat(64));
    const complete = JSON.parse((await run(process.execPath,
      [cli, 'check', root, '--policy', policy, '--investigative'])).stdout);
    assert.equal(complete.operations.length, 64);
    assert.equal(complete.coverage.resolver.publicSpkiContextLimitHits, 0);
    assert.equal(complete.check.incomplete, false);
    assert.equal(complete.check.outcome, 'no-violation-detected');
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('ambiguous same-line lexical indicators remain independent even with multiple static calls', () => {
  const call = { ...operation, column: 10 };
  const before = { ...finding, column: 2 };
  const argument = { ...finding, column: 22 };
  const after = { ...finding, column: 50 };
  const comment = { ...finding, column: 60, context: 'comment' };
  assert.deepEqual(unmatchedLexicalFindings([before, argument, after], [call]), [before, argument, after]);
  assert.deepEqual(unmatchedLexicalFindings([argument, after], [call, { ...call, column: 40 }]), [argument, after]);
  assert.deepEqual(unmatchedLexicalFindings([before], [call]), [before]);
  assert.deepEqual(unmatchedLexicalFindings([argument, comment], [call]), [comment]);
  assert.deepEqual(unmatchedLexicalFindings([argument], [{ ...call, column: undefined }]), [argument]);
  assert.deepEqual(unmatchedLexicalFindings([{ ...argument, column: 0 }], [call]), [{ ...argument, column: 0 }]);
  assert.deepEqual(unmatchedLexicalFindings([argument], [call]), []);
});

test('Guardian and migration retain ambiguous same-line strings and earlier indicators', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-lexical-ambiguity-'));
  const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
  const run = promisify(execFile);
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'a.mjs'), [
      "import { createHash } from 'node:crypto';",
      "createHash('md5'); const label = 'MD5';",
      "const alg = 'md5';",
      "const earlier = 'MD5'; createHash(alg);",
      "createHash('md5');"
    ].join('\n'));
    const direct = await scan(root);
    assert.equal(direct.operations.length, 3);
    assert.ok(direct.operations.every(item => item.algorithm === 'MD5'));
    assert.deepEqual(unmatchedLexicalFindings(direct.findings, direct.operations).map(item => item.line), [2, 3, 4]);
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'lexical-ambiguity-test', statuses: {} }));
    let report;
    try {
      await run(process.execPath, [cli, 'check', root, '--policy', policy, '--strict']);
      assert.fail('expected an inconclusive check');
    } catch (error) {
      assert.equal(error.code, 2, error.stderr || error.message);
      report = JSON.parse(error.stdout);
    }
    assert.equal(report.check.outcome, 'inconclusive');
    assert.equal(report.check.lexicalOnlyFindings, 3);
    assert.equal(report.blockedOperations.length, 0);
    const plan = JSON.parse((await run(process.execPath, [cli, 'plan', root, '--policy', policy])).stdout);
    assert.equal(plan.worklist.lexicalContexts.reduce((count, item) => count + item.count, 0), 3);
    assert.deepEqual(plan.worklist.lexicalOnly, ['MD5']);
    assert.deepEqual(plan.findings, report.findings);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('direct hash literal attribution survives reports and preserves unrelated evidence', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-literal-attribution-'));
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'a.mjs'), [
      "import { createHash } from 'node:crypto';",
      "createHash('md5'); const label = 'MD5';",
      "createHash('md5'); createHash('MD5');",
      "const alg = 'md5';",
      "createHash(alg); const later = 'MD5';",
      "createHash('\\u006d\\u0064\\u0035');",
      "createHash(",
      "  'md5');",
      "createHash('md5', { note: 'MD5' });"
    ].join('\n'));
    const direct = await scan(root);
    assert.deepEqual(direct.operations.map(item => [item.line, item.algorithmColumn]), [
      [2, 13], [3, 13], [3, 32], [5, null], [6, 13], [7, null], [9, 13]
    ]);
    const report = JSON.parse(JSON.stringify({ schemaVersion: '1.1', ...direct, inventory: { warnings: [] } }));
    const unmatched = unmatchedLexicalFindings(report.findings, report.operations);
    assert.deepEqual(unmatched.map(item => item.line), [2, 4, 5, 9]);
    assert.equal(migrationWorklist(report).lexicalContexts.reduce((sum, item) => sum + item.count, 0), 4);
    const summary = summarizePolicyCheck(report);
    assert.equal(summary.status, 'available');
    assert.equal(summary.counts.lexicalOnly, 4);
    assert.equal(summary.reportAuthenticityVerified, false);
    assert.ok(!JSON.stringify(summary).includes('a.mjs'));
    assert.ok(!JSON.stringify(summary).includes('algorithmColumn'));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('explicit missing or invalid literal attribution never falls back to a line heuristic', () => {
  const call = { ...operation, column: 1, algorithmColumn: 13 };
  const exact = { ...finding, column: 13 };
  const other = { ...finding, column: 30 };
  assert.deepEqual(unmatchedLexicalFindings([exact, other], [call]), [other]);
  assert.deepEqual(unmatchedLexicalFindings([exact, exact], [call]), [exact, exact]);
  for (const algorithmColumn of [null, 0, 1, '13', NaN, undefined]) {
    assert.deepEqual(unmatchedLexicalFindings([exact], [{ ...call, algorithmColumn }]), [exact]);
  }
  const unknown = { ...exact, context: 'unknown' };
  assert.deepEqual(unmatchedLexicalFindings([unknown], [call]), [unknown]);
  assert.deepEqual(unmatchedLexicalFindings([other], [operation]), []);
  assert.deepEqual(unmatchedLexicalFindings([other], [operation, call]), [other]);
});

test('native positional algorithm attribution preserves data and key strings on the same line', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-native-attribution-'));
  const lines = [
    "import { hash as digest, createHmac, createCipheriv, createDecipheriv } from 'node:crypto';",
    "digest('sha256', 'SHA256');",
    "createHmac('sha256', 'SHA256');",
    "createCipheriv('aes-256-gcm', 'AES-256-GCM', iv);",
    "createDecipheriv('aes-256-gcm', 'AES-256-GCM', iv);",
    "const algorithm = 'sha256';",
    "createHmac(algorithm, 'SHA256');",
    "function shadow(createHmac) { createHmac('sha256', 'SHA256'); }"
  ];
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'a.mjs'), lines.join('\n'));
    const result = await scan(root);
    assert.deepEqual(result.operations.map(item => [item.method, item.algorithm, item.algorithmColumn]), [
      ['hash', 'SHA-256', lines[1].indexOf("'") + 2],
      ['createHmac', 'SHA-256', lines[2].indexOf("'") + 2],
      ['createCipheriv', 'AES-GCM', lines[3].indexOf("'") + 2],
      ['createDecipheriv', 'AES-GCM', lines[4].indexOf("'") + 2],
      ['createHmac', 'SHA-256', null]
    ]);
    const unmatched = unmatchedLexicalFindings(result.findings, result.operations);
    assert.deepEqual(unmatched.map(item => [item.line, item.column]), [
      ...[1, 2, 3, 4].map(index => [index + 1, lines[index].lastIndexOf("'", lines[index].lastIndexOf("'") - 1) + 2]),
      [6, lines[5].indexOf("'") + 2],
      [7, lines[6].indexOf("'") + 2],
      [8, lines[7].indexOf("'") + 2],
      [8, lines[7].lastIndexOf("'", lines[7].lastIndexOf("'") - 1) + 2]
    ]);
    const report = JSON.parse(JSON.stringify({ schemaVersion: '1.1', ...result, inventory: { warnings: [] } }));
    assert.equal(migrationWorklist(report).lexicalContexts.reduce((sum, item) => sum + item.count, 0), 8);
    assert.equal(summarizePolicyCheck(report).counts.lexicalOnly, 8);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('raw and escaped lexical coordinates agree with parser line endings and UTF-16 columns', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-coordinate-attribution-'));
  const lines = [
    "import { createHash } from 'node:crypto';",
    "const marker = '🙂'; createHash('md5'); const label = 'MD5';",
    "// MD5",
    "createHash('\\u006d\\u0064\\u0035');"
  ];
  try {
    await writeFile(join(root, 'package.json'), '{}');
    const endings = ['\n', '\r\n', '\r', '\u2028', '\u2029'];
    for (let index = 0; index < endings.length; index++) {
      await writeFile(join(root, 'a' + index + '.mjs'), lines.join(endings[index]));
    }
    const result = await scan(root);
    assert.equal(result.operations.length, endings.length * 2);
    assert.equal(result.semanticSkipped.length, 0);
    for (let index = 0; index < endings.length; index++) {
      const file = 'a' + index + '.mjs';
      const operations = result.operations.filter(item => item.file === file);
      const findings = result.findings.filter(item => item.file === file);
      assert.deepEqual(operations.map(item => [item.line, item.algorithmColumn]), [
        [2, lines[1].indexOf('md5') + 1], [4, 13]
      ]);
      assert.deepEqual(findings.map(item => [item.line, item.column, item.context]), [
        [2, lines[1].indexOf('md5') + 1, 'string'],
        [2, lines[1].indexOf('MD5') + 1, 'string'],
        [3, 4, 'comment'],
        [4, 13, 'string']
      ]);
      assert.deepEqual(unmatchedLexicalFindings(findings, operations).map(item => [item.line, item.column]), [
        [2, lines[1].indexOf('MD5') + 1], [3, 4]
      ]);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('multiline native literal attribution keeps call and argument locations distinct', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-multiline-attribution-'));
  const lines = [
    "import { createHash, createHmac } from 'node:crypto';",
    "createHash( // MD5",
    "  'md5'); const label = 'MD5';",
    "createHmac(",
    "  '\\u0073ha256', 'SHA256');",
    "const algorithm = 'md5';",
    "createHash(",
    "  algorithm); const later = 'MD5';",
    "createHash('md5');"
  ];
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'a.mjs'), lines.join('\r\n'));
    const result = await scan(root);
    assert.deepEqual(result.operations.map(item => [item.line, item.algorithmColumn, item.algorithmLocation]), [
      [2, null, { line: 3, column: 4 }],
      [4, null, { line: 5, column: 4 }],
      [7, null, undefined],
      [9, 13, undefined]
    ]);
    const report = JSON.parse(JSON.stringify({ schemaVersion: '1.1', ...result, inventory: { warnings: [] } }));
    const unmatched = unmatchedLexicalFindings(report.findings, report.operations);
    assert.deepEqual(unmatched.map(item => [item.line, item.column]), [
      [2, lines[1].indexOf('MD5') + 1],
      [3, lines[2].indexOf('MD5') + 1],
      [5, lines[4].indexOf('SHA256') + 1],
      [6, lines[5].indexOf('md5') + 1],
      [8, lines[7].indexOf('MD5') + 1]
    ]);
    assert.equal(migrationWorklist(report).lexicalContexts.reduce((sum, item) => sum + item.count, 0), 5);
    const summary = summarizePolicyCheck(report);
    assert.equal(summary.counts.lexicalOnly, 5);
    assert.equal(summary.reportAuthenticityVerified, false);
    assert.ok(!JSON.stringify(summary).includes('algorithmLocation'));
    const legacy = report.operations.map(({ algorithmLocation, ...item }) => item);
    assert.equal(unmatchedLexicalFindings(report.findings, legacy).length, 7);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('multiline correlation rejects invalid locations and duplicate evidence', () => {
  const call = { ...operation, column: 10, algorithmColumn: null, algorithmLocation: { line: 3, column: 4 } };
  const exact = { ...finding, line: 3, column: 4 };
  const sameLine = { ...finding, column: 15 };
  const later = { ...exact, column: 20 };
  assert.deepEqual(unmatchedLexicalFindings([sameLine, exact, later], [call]), [sameLine, later]);
  assert.deepEqual(unmatchedLexicalFindings([exact, exact], [call]), [exact, exact]);
  for (const algorithmLocation of [null, undefined, {}, { line: 2, column: 15 },
    { line: 1, column: 4 }, { line: 3, column: 0 }, { line: '3', column: 4 },
    { line: 3, column: '4' }, { line: Infinity, column: 4 }]) {
    assert.deepEqual(unmatchedLexicalFindings([sameLine, exact], [{ ...call, algorithmLocation }]), [sameLine, exact]);
  }
  assert.deepEqual(unmatchedLexicalFindings([sameLine, exact], [{ ...call, algorithmColumn: 15 }]), [sameLine, exact]);
  assert.deepEqual(unmatchedLexicalFindings([exact], [{ ...call, column: undefined }]), [exact]);
  const oldCall = { ...operation, line: 3, column: 1 };
  assert.deepEqual(unmatchedLexicalFindings([later], [oldCall, call]), [later]);
  const unknown = { ...exact, context: 'unknown' };
  assert.deepEqual(unmatchedLexicalFindings([unknown], [call]), [unknown]);
});

test('WebCrypto attributes direct digest and AES name literals without absorbing other fields', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-webcrypto-attribution-'));
  const lines = [
    "import { webcrypto } from 'node:crypto';",
    "webcrypto.subtle.digest('SHA-256', data); const label = 'SHA-256';",
    "webcrypto.subtle.digest({",
    "  name: 'SHA-384', label: 'SHA-384'",
    "}, data);",
    "webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data); const mode = 'AES-GCM';",
    "webcrypto.subtle.decrypt({",
    "  'name': 'AES-CBC', iv",
    "}, key, data);"
  ];
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'a.mjs'), lines.join('\n'));
    const report = await scan(root);
    assert.deepEqual(report.operations.map(item => [item.method, item.algorithm, item.algorithmColumn, item.algorithmLocation]), [
      ['digest', 'SHA-256', lines[1].indexOf('SHA-256') + 1, undefined],
      ['digest', 'SHA-384', null, { line: 4, column: lines[3].indexOf('SHA-384') + 1 }],
      ['encrypt', 'AES-GCM', lines[5].indexOf('AES-GCM') + 1, undefined],
      ['decrypt', 'AES-CBC', null, { line: 8, column: lines[7].indexOf('AES-CBC') + 1 }]
    ]);
    const unmatched = unmatchedLexicalFindings(report.findings, report.operations);
    assert.deepEqual(unmatched.map(item => [item.line, item.column]), [
      [2, lines[1].lastIndexOf('SHA-256') + 1],
      [4, lines[3].lastIndexOf('SHA-384') + 1],
      [6, lines[5].lastIndexOf('AES-GCM') + 1]
    ]);
    const serialized = JSON.parse(JSON.stringify({ schemaVersion: '1.1', ...report, inventory: { warnings: [] } }));
    assert.equal(migrationWorklist(serialized).lexicalContexts.reduce((sum, item) => sum + item.count, 0), 3);
    const summary = summarizePolicyCheck(serialized);
    assert.equal(summary.status, 'available');
    assert.equal(summary.counts.lexicalOnly, 3);
    assert.equal(summary.reportAuthenticityVerified, false);
    assert.ok(!JSON.stringify(summary).includes('algorithmLocation'));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('WebCrypto attribution does not guess locations for indirect or ambiguous options', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-webcrypto-indirect-'));
  const lines = [
    "import { webcrypto } from 'node:crypto';",
    "const digest = 'SHA-256';",
    "webcrypto.subtle.digest(digest, data); const other = 'SHA-256';",
    "webcrypto.subtle.digest({ name: 'SHA-1', name: 'SHA-512' }, data);",
    "webcrypto.subtle.digest({ name: 'SHA-384', ...options }, data);",
    "function unrelated(webcrypto) { webcrypto.subtle.digest('SHA-256', data); }"
  ];
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'a.mjs'), lines.join('\n'));
    const report = await scan(root);
    const indirect = report.operations.find(item => item.line === 3);
    assert.equal(indirect?.algorithm, 'SHA-256');
    assert.equal(indirect.algorithmColumn, null);
    assert.equal(indirect.algorithmLocation, undefined);
    assert.ok(!report.operations.some(item => item.line === 6));
    assert.ok(report.operations.every(item => item.algorithmColumn == null && item.algorithmLocation === undefined));
    assert.equal(unmatchedLexicalFindings(report.findings, report.operations).length, report.findings.length);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('WebCrypto attributes bounded typed options and separates wrapping from imported key names', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-webcrypto-typed-'));
  const lines = [
    "import { webcrypto } from 'node:crypto';",
    "webcrypto.subtle.digest(('SHA-256' as const), data);",
    "webcrypto.subtle.generateKey(({ name: ('HMAC' as const), hash: 'SHA-256' } as const), true, usages);",
    "webcrypto.subtle.importKey('raw', bytes, { name: 'AES-GCM' }, false, usages);",
    "webcrypto.subtle.wrapKey('raw', key, wrapping, { name: 'AES-KW' });",
    "webcrypto.subtle.unwrapKey('raw', bytes, wrapping,",
    "  { name: 'AES-KW' }, { name: 'AES-GCM' }, false, usages);",
    "webcrypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }); const label = 'HMAC';"
  ];
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'a.ts'), lines.join('\n'));
    const result = await scan(root);
    assert.deepEqual(result.operations.map(item => [item.method, item.algorithm, item.algorithmColumn, item.algorithmLocation]), [
      ['digest', 'SHA-256', lines[1].indexOf('SHA-256') + 1, undefined],
      ['generateKey', 'HMAC', lines[2].indexOf('HMAC') + 1, undefined],
      ['importKey', 'AES-GCM', lines[3].indexOf('AES-GCM') + 1, undefined],
      ['wrapKey', 'AES-KW', lines[4].indexOf('AES-KW') + 1, undefined],
      ['unwrapKey', 'AES-KW', null, { line: 7, column: lines[6].indexOf('AES-KW') + 1 }],
      ['unwrapKey', 'AES-GCM', null, { line: 7, column: lines[6].indexOf('AES-GCM') + 1 }],
      ['generateKey', 'HMAC', lines[7].indexOf('HMAC') + 1, undefined]
    ]);
    const unmatched = unmatchedLexicalFindings(result.findings, result.operations);
    assert.deepEqual(unmatched.map(item => [item.line, item.algorithm, item.column])
      .sort((a, b) => a[0] - b[0] || a[2] - b[2]), [
      [3, 'SHA-256', lines[2].indexOf('SHA-256') + 1],
      [8, 'SHA-256', lines[7].indexOf('SHA-256') + 1],
      [8, 'HMAC', lines[7].lastIndexOf('HMAC') + 1]
    ]);
    const report = JSON.parse(JSON.stringify({ schemaVersion: '1.1', ...result, inventory: { warnings: [] } }));
    const summary = summarizePolicyCheck(report);
    assert.equal(summary.status, 'available');
    assert.equal(summary.counts.lexicalOnly, 3);
    assert.equal(migrationWorklist(report).lexicalContexts.reduce((sum, item) => sum + item.count, 0), 3);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('WebCrypto RSA compound names attribute only an existing literal lexical indicator', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-webcrypto-rsa-'));
  const lines = [
    "import { webcrypto } from 'node:crypto';",
    "webcrypto.subtle.generateKey({ name: 'RSA-PSS', hash: 'SHA-256' }); const label = 'RSA';",
    "webcrypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, key, data);",
    "webcrypto.subtle.encrypt({",
    "  name: 'RSA-OAEP'",
    "}, key, data);",
    "webcrypto.subtle.verify('RSASSA-PKCS1-v1_5', key, signature, data); const other = 'RSA';",
    "const algorithm = 'RSA-OAEP';",
    "webcrypto.subtle.encrypt(algorithm, key, data); const hint = 'RSA';",
    "webcrypto.subtle.decrypt('\\u0052SA-OAEP', key, data); const escapedHint = 'RSA';"
  ];
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'a.mjs'), lines.join('\n'));
    const result = await scan(root);
    assert.deepEqual(result.operations.map(item => [item.method, item.algorithm, item.algorithmColumn, item.algorithmLocation]), [
      ['generateKey', 'RSA', lines[1].indexOf('RSA-PSS') + 1, undefined],
      ['sign', 'RSA', lines[2].indexOf('RSA-PSS') + 1, undefined],
      ['encrypt', 'RSA', null, { line: 5, column: lines[4].indexOf('RSA-OAEP') + 1 }],
      ['verify', 'RSA', null, undefined],
      ['encrypt', 'RSA', null, undefined],
      ['decrypt', 'RSA', null, undefined]
    ]);
    const remaining = unmatchedLexicalFindings(result.findings, result.operations)
      .map(item => [item.line, item.algorithm, item.column])
      .sort((a, b) => a[0] - b[0] || a[2] - b[2]);
    assert.deepEqual(remaining, [
      [2, 'SHA-256', lines[1].indexOf('SHA-256') + 1],
      [2, 'RSA', lines[1].lastIndexOf('RSA') + 1],
      [7, 'RSA', lines[6].lastIndexOf('RSA') + 1],
      [8, 'RSA', lines[7].indexOf('RSA-OAEP') + 1],
      [9, 'RSA', lines[8].lastIndexOf('RSA') + 1],
      [10, 'RSA', lines[9].lastIndexOf('RSA') + 1]
    ]);
    const report = JSON.parse(JSON.stringify({ schemaVersion: '1.1', ...result, inventory: { warnings: [] } }));
    const summary = summarizePolicyCheck(report);
    assert.equal(summary.status, 'available');
    assert.equal(summary.counts.lexicalOnly, 6);
    assert.equal(migrationWorklist(report).lexicalContexts.reduce((sum, item) => sum + item.count, 0), 6);
    assert.ok(!JSON.stringify(summary).includes('algorithmLocation'));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
