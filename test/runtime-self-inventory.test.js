import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildRuntimePackage } from '../scripts/runtime-package.js';
import { scan } from '../packages/scanner/index.js';
import { evaluate } from '../packages/policy/index.js';
import { blockedOperations, parsePolicySource } from '../packages/policy/custom.js';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';
import { compareReports } from '../packages/reports/diff.js';
import { prepareMigrationReview, verifyMigrationReview } from '../packages/migration/snapshot.js';
import { recordMigrationDecision, assessMigrationDecision } from '../packages/migration/decision.js';
import { summarizeMigrationReview } from '../packages/migration/summary.js';

const policySource = JSON.stringify({
  version: 'runtime-candidate-regression',
  statuses: {},
  rules: [
    { algorithm: 'P-256', purpose: 'signature', status: 'blocked' },
    { algorithm: 'ML-KEM', purpose: 'decapsulation', status: 'blocked' }
  ]
});

function assertLocatedCandidates(report, file) {
  const options = { includeLocations: true };
  const bom = toCbom(report, options);
  const plain = toCbom(report);
  const property = value => value.properties.find(item => item.name === 'cryptobridge:candidate-groups').value;
  const groups = JSON.parse(property(bom));
  const operations = report.operations;
  assert.equal(groups.length, 7);
  assert.deepEqual(bom.components, []);
  assert.ok(!JSON.stringify(plain).includes(file));
  assert.ok(!toCbomXml(report).includes(file));
  for (const operation of operations) {
    const group = groups.find(item => item.purpose === operation.purpose &&
      JSON.stringify(item.possibleAlgorithms) === JSON.stringify(operation.possibleAlgorithms));
    assert.ok(group);
    assert.deepEqual(group.locationCoverage, { withLine: 1, fileOnly: 0, omitted: 0 });
    assert.deepEqual(group.occurrences, [{ location: file, line: operation.line }]);
  }
  const withoutLocations = groups.map(({ locationCoverage, occurrences, ...group }) => group);
  assert.deepEqual(withoutLocations, JSON.parse(property(plain)));
  assert.deepEqual(toCbom({ ...report, operations: [...operations].reverse() }, options), bom);
  const xml = toCbomXml(report, options);
  assert.ok(xml.includes('<property name="cryptobridge:candidate-groups">' +
    property(bom).replaceAll('"', '&quot;') + '</property>'));
  assert.ok(!xml.includes('type="cryptographic-asset"'));
  return { bom, xml };
}

function assertCandidateConsumers(result, operations, file) {
  const active = parsePolicySource(policySource);
  const assessed = evaluate(operations, active);
  assert.ok(assessed.every(item => item.status === 'unknown' && item.algorithm === null));
  assert.deepEqual(blockedOperations(assessed), []);
  const possibleBlocked = assessed.filter(item => item.possibleAlgorithmStatuses.some(candidate => candidate.status === 'blocked'));
  assert.deepEqual(possibleBlocked.map(item => item.method), ['sign', 'decapsulate']);
  for (const item of assessed) {
    assert.deepEqual(item.possibleAlgorithmStatuses.map(candidate => candidate.algorithm), item.possibleAlgorithms);
  }
  const report = {
    ...result, schemaVersion: '1.1', policyVersion: active.version,
    policyBaseVersion: active.baseVersion, policySha256: active.sha256,
    operations: assessed, findings: evaluate(result.findings.filter(item => item.file === file), active)
  };
  const bom = toCbom(report);
  assert.deepEqual(bom.components, []);
  const properties = Object.fromEntries(bom.properties.map(item => [item.name, item.value]));
  assert.equal(properties['cryptobridge:unresolved-operations'], '7');
  assert.equal(properties['cryptobridge:partial-alternative-operations'], '7');
  assert.deepEqual(JSON.parse(properties['cryptobridge:possible-algorithm-counts']),
    { Ed25519: 3, 'ML-DSA': 3, 'ML-KEM': 3, 'P-256': 3 });
  assert.deepEqual(JSON.parse(properties['cryptobridge:unresolved-by-purpose']),
    { 'key-generation': 1, signature: 2, verification: 2, encapsulation: 1, decapsulation: 1 });
  const candidateGroups = JSON.parse(properties['cryptobridge:candidate-groups']);
  assert.equal(candidateGroups.length, 7);
  for (const operation of assessed) {
    assert.ok(candidateGroups.some(group => group.purpose === operation.purpose &&
      group.role === 'operation' && group.incomplete && group.count === 1 &&
      JSON.stringify(group.possibleAlgorithms) === JSON.stringify(operation.possibleAlgorithms)));
  }
  const xml = toCbomXml(report);
  assert.ok(xml.includes('<property name="cryptobridge:partial-alternative-operations">7</property>'));
  assert.ok(xml.includes('<property name="cryptobridge:unresolved-operations">7</property>'));
  assert.ok(xml.includes('<property name="cryptobridge:possible-algorithm-counts">' +
    properties['cryptobridge:possible-algorithm-counts'].replaceAll('"', '&quot;') + '</property>'));
  assert.ok(xml.includes('<property name="cryptobridge:candidate-groups">' +
    properties['cryptobridge:candidate-groups'].replaceAll('"', '&quot;') + '</property>'));
  assert.ok(!xml.includes('type="cryptographic-asset"'));
  assert.ok(!xml.includes(file));
  assert.deepEqual(toCbom(report), bom);
  assertLocatedCandidates(report, file);
  const { worklist, snapshot } = prepareMigrationReview(report);
  assert.equal(worklist.operations.length, 7);
  assert.equal(worklist.review.state, 'investigation-required');
  assert.equal(worklist.review.executionAuthorized, false);
  assert.equal(snapshot.executionAuthorized, false);
  assert.equal(snapshot.status, 'bound');
  assert.equal(verifyMigrationReview(report, worklist, snapshot), true);
  for (const item of worklist.operations) {
    const source = assessed.find(operation => operation.line === item.locations[0].line &&
      operation.column === item.locations[0].column);
    assert.ok(source);
    assert.equal(item.algorithm, null);
    assert.equal(item.priority, 'investigate');
    assert.equal(item.approvalRequired, true);
    assert.deepEqual(item.possibleAlgorithms, source.possibleAlgorithms);
    assert.deepEqual(item.possibleAlgorithmStatuses, source.possibleAlgorithmStatuses);
    assert.equal(item.possibleAlgorithmsIncomplete, true);
    assert.equal(item.review.state, 'investigation-required');
    assert.equal(item.review.executionAuthorized, false);
    assert.ok(item.review.reasons.includes('unresolved-algorithm'));
    assert.ok(item.review.reasons.includes('incomplete-candidates'));
    assert.equal(item.review.reasons.includes('possible-policy-block'), possibleBlocked.includes(source));
  }
  const changed = structuredClone(report);
  changed.operations[0].possibleAlgorithms = changed.operations[0].possibleAlgorithms.filter(item => item !== 'ML-KEM');
  changed.operations[0].possibleAlgorithmStatuses = changed.operations[0].possibleAlgorithmStatuses.filter(item => item.algorithm !== 'ML-KEM');
  assert.equal(verifyMigrationReview(changed, worklist, snapshot), false);
  const diff = compareReports(report, changed);
  assert.equal(diff.operationChanges.length, 2);
  assert.ok(diff.operationChanges.every(item => item.method === 'generateKeyPairSync' &&
    item.algorithm === null && item.possibleAlgorithmsIncomplete === true));
  assert.deepEqual(diff.operationChanges.map(item => item.change).sort(), [-1, 1]);
}

function assertCandidateDecisions(report, withManifest) {
  const { worklist, snapshot } = prepareMigrationReview(report);
  assert.equal(snapshot.status, 'bound');
  assert.equal(snapshot.provenance, 'reported');
  assert.equal(worklist.review.state, 'investigation-required');
  const metadata = {
    reviewerId: 'fixture-reviewer',
    reviewedAt: '2026-01-01T00:00:00.000Z',
    decision: 'recommend-review',
    artifacts: [
      { kind: 'test-evidence', id: 'fixture-test', sha256: 'a'.repeat(64) },
      { kind: 'rollback-plan', id: 'fixture-rollback', sha256: 'b'.repeat(64) },
      { kind: 'compatibility-review', id: 'fixture-compatibility', sha256: 'c'.repeat(64) },
      { kind: 'key-lifecycle-review', id: 'fixture-keys', sha256: 'd'.repeat(64) }
    ]
  };
  assert.throws(() => recordMigrationDecision(report, worklist, snapshot, metadata), /recommendation requires/);
  const deferred = recordMigrationDecision(report, worklist, snapshot, { ...metadata, decision: 'defer' });
  const persisted = JSON.parse(JSON.stringify({ report, worklist, snapshot, record: deferred }));
  const current = assessMigrationDecision(persisted.report, persisted.worklist, persisted.snapshot, persisted.record);
  assert.deepEqual(current, { status: 'current', artifactsVerified: false, approvalRequired: true, executionAuthorized: false });
  const summary = summarizeMigrationReview(persisted.report, persisted.worklist, persisted.snapshot, persisted.record);
  assert.equal(summary.status, 'available');
  assert.equal(summary.provenance, 'reported');
  assert.equal(summary.reviewState, 'investigation-required');
  assert.equal(summary.decisionStatus, 'current');
  assert.equal(summary.coverage.analysisIncomplete, !withManifest);
  assert.equal(summary.operations.groups, 7);
  assert.equal(summary.operations.occurrences, 7);
  assert.equal(summary.operations.investigationGroups, 7);
  assert.equal(summary.operations.reviewGroups, 0);
  assert.equal(summary.operations.byPurpose.signature, 4);
  assert.equal(summary.operations.byPurpose.keyEstablishment, 2);
  assert.equal(summary.operations.byPurpose.keyManagement, 1);
  assert.equal(summary.operations.byReason['unresolved-algorithm'], 7);
  assert.equal(summary.operations.byReason['incomplete-candidates'], 7);
  assert.equal(summary.operations.byReason['possible-policy-block'], 2);
  assert.equal(summary.approvalRequired, true);
  assert.equal(summary.executionAuthorized, false);
  const serialized = JSON.stringify(summary);
  assert.ok(Buffer.byteLength(serialized, 'utf8') <= 4096);
  for (const privateValue of ['node.mjs', report.policyVersion, report.scannerBuild,
    snapshot.evidenceSha256, snapshot.worklistSha256, deferred.reviewerId,
    deferred.reviewedAt, deferred.recordSha256, ...deferred.artifacts.map(item => item.id)]) {
    assert.equal(serialized.includes(privateValue), false, privateValue);
  }
  const changed = structuredClone(report);
  const operation = changed.operations.find(item => item.method === 'generateKeyPairSync');
  operation.possibleAlgorithms = operation.possibleAlgorithms.filter(item => item !== 'ML-KEM');
  operation.possibleAlgorithmStatuses = operation.possibleAlgorithmStatuses.filter(item => item.algorithm !== 'ML-KEM');
  const next = prepareMigrationReview(changed);
  assert.deepEqual(assessMigrationDecision(changed, next.worklist, next.snapshot, deferred),
    { status: 'stale', artifactsVerified: false, approvalRequired: true, executionAuthorized: false });
  assert.equal(summarizeMigrationReview(changed, next.worklist, next.snapshot, deferred).decisionStatus, 'stale');
  assert.equal(summarizeMigrationReview(report, worklist, snapshot, { ...deferred, executionAuthorized: true }).decisionStatus, 'invalid');
  const edited = structuredClone(worklist);
  edited.review.executionAuthorized = true;
  assert.deepEqual(summarizeMigrationReview(report, edited, snapshot, deferred),
    { schemaVersion: '1.0', status: 'unavailable', approvalRequired: true, executionAuthorized: false });
}

async function assertCandidateExports(cli, temp, report, expectedExit) {
  const expected = assertLocatedCandidates(report, 'node.mjs');
  const plain = toCbom(report);
  const coverage = plain.properties.find(item => item.name === 'cryptobridge:coverage').value;
  assert.equal(coverage === 'incomplete or unknown', expectedExit === 2);
  const reportPath = join(temp, 'candidate-report.json');
  await writeFile(reportPath, JSON.stringify(report));
  for (const flags of [[], ['--include-locations'], ['--xml', '--include-locations'], ['--xml'],
    ['--include-candidate-components'], ['--xml', '--include-locations', '--include-candidate-components']]) {
    const exported = spawnSync(process.execPath, [cli, 'cbom', reportPath, ...flags], {
      encoding: 'utf8', timeout: 30000, maxBuffer: 4 * 1024 * 1024
    });
    assert.ifError(exported.error);
    assert.equal(exported.status, 2, exported.stderr || coverage);
    if (flags.includes('--include-candidate-components')) {
      const options = { includeLocations: flags.includes('--include-locations'), includeCandidateComponents: true };
      if (flags.includes('--xml')) assert.equal(exported.stdout, toCbomXml(report, options));
      else assert.deepEqual(JSON.parse(exported.stdout), toCbom(report, options));
    } else if (flags.includes('--xml')) {
      assert.equal(exported.stdout, flags.includes('--include-locations') ? expected.xml : toCbomXml(report));
    } else {
      assert.deepEqual(JSON.parse(exported.stdout), flags.includes('--include-locations') ? expected.bom : plain);
    }
  }
}

async function assertCandidateMcp(temp, reports) {
  const entry = fileURLToPath(new URL('../packages/agents/stdio.js', import.meta.url));
  const args = ['--workspace', temp, '--policy', 'candidate-policy.json'];
  for (const [id, report] of reports) {
    await writeFile(join(temp, id + '.json'), JSON.stringify(report));
    args.push('--report', id + '=' + id + '.json', '--allow-cbom', id);
  }
  await writeFile(join(temp, 'restricted.json'), JSON.stringify(reports[0][1]));
  args.push('--report', 'restricted=restricted.json');
  const unavailable = { schemaVersion: '1.0', status: 'unavailable', approvalRequired: true, executionAuthorized: false };
  for (const modern of [false, true]) {
    const meta = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28',
      'io.modelcontextprotocol/clientCapabilities': {} };
    const rpc = (id, method, params = {}) => ({ jsonrpc: '2.0', id, method,
      params: modern ? { ...params, _meta: meta } : params });
    const messages = modern ? [] : [rpc(1, 'initialize', {
      protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'runtime-fixture', version: '1' }
    }), { jsonrpc: '2.0', method: 'notifications/initialized' }];
    const call = (id, name, reportId) => rpc(id, 'tools/call', { name, arguments: { reportId } });
    messages.push(rpc(2, 'tools/list'));
    for (const [index, [id]] of reports.entries()) {
      messages.push(call(3 + index * 3, 'plan_migration', id),
        call(4 + index * 3, 'check_policy', id), call(5 + index * 3, 'export_cbom', id));
    }
    messages.push(call(9, 'export_cbom', 'restricted'), call(10, 'plan_migration', 'unregistered'));
    const run = spawnSync(process.execPath, [entry, ...args], {
      input: messages.map(item => JSON.stringify(item)).join('\n') + '\n',
      encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024
    });
    assert.ifError(run.error);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.stderr, '');
    const responses = new Map(run.stdout.trim().split('\n').map(line => {
      const value = JSON.parse(line);
      return [value.id, value];
    }));
    assert.equal(responses.size, modern ? 9 : 10);
    const tools = responses.get(2).result.tools;
    assert.ok(tools.every(tool => tool.annotations.readOnlyHint && !tool.annotations.destructiveHint));
    const decode = id => {
      const response = responses.get(id).result;
      const serialized = response.content[0].text;
      assert.ok(Buffer.byteLength(serialized, 'utf8') <= 4096);
      return JSON.parse(serialized);
    };
    for (const [index, [, report]] of reports.entries()) {
      const summary = decode(3 + index * 3);
      assert.deepEqual(summary, summarizeMigrationReview(report, report.worklist, report.reviewSnapshot, report.reviewDecision));
      assert.equal(summary.status, 'available');
      assert.equal(summary.decisionStatus, 'current');
      assert.equal(summary.operations.investigationGroups, 7);
      const policy = decode(4 + index * 3);
      assert.equal(policy.status, 'available');
      assert.equal(policy.outcome, 'inconclusive');
      assert.equal(policy.reportedPolicyMatches, true);
      assert.equal(policy.reportAuthenticityVerified, false);
      assert.equal(policy.sourceRevalidated, false);
      assert.equal(policy.counts.operations, 7);
      assert.equal(policy.counts.blocked, 0);
      assert.equal(policy.counts.possibleBlocked, 2);
      assert.equal(policy.counts.unresolved, 7);
      const exported = decode(5 + index * 3);
      assert.equal(exported.status, 'available');
      assert.equal(exported.reportAuthenticityVerified, false);
      assert.equal(exported.sourceRevalidated, false);
      assert.deepEqual(exported.cbom.components, []);
      const props = Object.fromEntries(exported.cbom.properties.map(item => [item.name, item.value]));
      const local = Object.fromEntries(toCbom(report).properties.map(item => [item.name, item.value]));
      for (const name of ['unresolved-operations', 'unresolved-by-purpose', 'possible-algorithm-counts',
        'partial-alternative-operations', 'coverage']) {
        assert.equal(props['cryptobridge:' + name], local['cryptobridge:' + name]);
      }
      for (const name of ['candidate-groups', 'candidate-group-detail', 'candidate-location-detail']) {
        assert.equal(Object.hasOwn(props, 'cryptobridge:' + name), false);
      }
      for (const value of [summary, policy, exported]) {
        assert.equal(value.approvalRequired, true);
        assert.equal(value.executionAuthorized, false);
      }
      for (const marker of ['node.mjs', temp, report.scannerBuild, report.policySha256,
        report.reviewSnapshot.evidenceSha256, report.reviewDecision.reviewerId, report.reviewDecision.recordSha256]) {
        assert.equal(run.stdout.includes(marker), false, marker);
      }
    }
    assert.deepEqual(decode(9), unavailable);
    assert.deepEqual(decode(10), unavailable);
    assert.equal(responses.get(9).result.isError, true);
    assert.equal(responses.get(10).result.isError, true);
  }
}

async function assertCandidateGate(temp, source) {
  const root = join(temp, 'provider-only');
  await mkdir(root);
  await writeFile(join(root, 'node.mjs'), source);
  const policyPath = join(temp, 'candidate-policy.json');
  await writeFile(policyPath, policySource);
  const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
  const reports = [];
  for (const withManifest of [false, true]) {
    if (withManifest) {
      await writeFile(join(root, 'package.json'), JSON.stringify({ name: 'runtime-candidate-fixture', version: '0.0.0', private: true, type: 'module' }));
    }
    for (const mode of ['--strict', '--investigative']) {
      const run = spawnSync(process.execPath, [cli, 'check', root, '--policy', policyPath, mode], {
        encoding: 'utf8', timeout: 30000, maxBuffer: 4 * 1024 * 1024
      });
      assert.ifError(run.error);
      assert.equal(run.status, 2, run.stderr);
      const report = JSON.parse(run.stdout);
      assert.equal(report.check.outcome, 'inconclusive');
      assert.equal(report.check.unresolvedOperations, 7);
      assert.deepEqual(report.blockedOperations, []);
      assert.deepEqual(report.possibleBlockedOperations.map(item => item.method), ['sign', 'decapsulate']);
      assert.equal(report.operations.length, 7);
      assert.ok(report.operations.every(item => item.algorithm === null && item.possibleAlgorithmsIncomplete === true));
      assert.deepEqual(report.inventory.warnings, withManifest ? [] : ['No root package.json']);
      if (mode === '--strict') {
        await assertCandidateExports(cli, temp, report, withManifest ? 0 : 2);
        assertCandidateDecisions(report, withManifest);
        const { worklist, snapshot } = prepareMigrationReview(report);
        const reviewDecision = recordMigrationDecision(report, worklist, snapshot, {
          reviewerId: 'fixture-mcp-reviewer', reviewedAt: '2026-01-01T00:00:00.000Z',
          decision: 'defer', artifacts: []
        });
        reports.push([withManifest ? 'with-manifest' : 'without-manifest',
          { ...report, worklist, reviewSnapshot: snapshot, reviewDecision }]);
      }
    }
  }
  await assertCandidateMcp(temp, reports);
}

test('packaged Runtime self-inventory retains all seven native sites and bounded suite candidates', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'cryptobridge-self-inventory-'));
  const target = join(temp, 'package');
  try {
    const manifest = await buildRuntimePackage(target);
    assert.equal(manifest.dependencies, undefined);
    const result = await scan(target, { exclude: ['doc', 'package.json'], includeTests: false });
    assert.equal(result.coverage.truncated, false);
    assert.deepEqual(result.skipped, []);
    assert.deepEqual(result.semanticSkipped, []);
    assert.deepEqual(result.auxiliaryOperations.filter(item => item.file === 'packages/providers/index.js'), [{
      file: 'packages/providers/index.js', library: 'node:crypto', method: 'timingSafeEqual',
      line: 37, column: 71, category: 'constant-time-comparison'
    }]);
    assert.deepEqual(result.lexicalSkipped, []);
    const file = 'packages/providers/node.js';
    const operations = result.operations.filter(item => item.file === file && item.library === 'node:crypto');
    assert.deepEqual(operations.map(item => [item.method, item.purpose]), [
      ['generateKeyPairSync', 'key-generation'],
      ['sign', 'signature'],
      ['sign', 'signature'],
      ['verify', 'verification'],
      ['verify', 'verification'],
      ['encapsulate', 'encapsulation'],
      ['decapsulate', 'decapsulation']
    ]);
    const source = await readFile(join(target, file), 'utf8');
    const lines = source.split('\n');
    const candidates = [['Ed25519','ML-DSA','ML-KEM','P-256'], ['P-256'], ['Ed25519','ML-DSA'],
      ['P-256'], ['Ed25519','ML-DSA'], ['ML-KEM'], ['ML-KEM']];
    for (const [index, item] of operations.entries()) {
      assert.equal(item.confidence, 'static-call');
      assert.equal(item.algorithm, null);
      assert.deepEqual(item.possibleAlgorithms, candidates[index]);
      assert.equal(item.possibleAlgorithmsIncomplete, true);
      assert.ok(lines[item.line - 1].slice(item.column - 1).startsWith('crypto.' + item.method + '('));
    }
    const lexical = new Set(result.findings.filter(item => item.file === file && item.context === 'string').map(item => item.algorithm));
    for (const family of ['Ed25519', 'P-256', 'SHA-256', 'ML-DSA', 'ML-KEM']) {
      assert.ok(lexical.has(family), family);
    }
    assertCandidateConsumers(result, operations, file);
    await assertCandidateGate(temp, source);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});
