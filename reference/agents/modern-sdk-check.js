import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { verifyModernSdkLock } from './modern-sdk-lock.js';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const [checkout, output, archive] = process.argv.slice(2);
if (!checkout || !output) throw new Error('Expected checkout and evidence output');
const entry = resolve(checkout, 'packages/agents/stdio.js');
const toolkit = JSON.parse(await readFile(resolve(checkout, 'package.json'), 'utf8'));
assert.equal(toolkit.name, 'cryptobridge-research');
const target = archive ? 'installed-private-preview' : 'source-checkout';
const archiveSha256 = archive ? createHash('sha256').update(await readFile(archive)).digest('hex') : undefined;
if (archive) {
  const installed = toolkit;
  assert.equal(installed.private, true);
  assert.equal(installed.publishConfig, undefined);
}
const { prepareMigrationReview } = await import(pathToFileURL(resolve(checkout, 'packages/migration/snapshot.js')));
const manifest = JSON.parse(await readFile(new URL('./node_modules/@modelcontextprotocol/client/package.json', import.meta.url)));
assert.equal(manifest.version, '2.4.0');
const lockBytes = await readFile(new URL('./package-lock.json', import.meta.url));
const lock = verifyModernSdkLock(lockBytes, JSON.parse(await readFile(new URL('./package.json', import.meta.url))));
const root = await mkdtemp(join(tmpdir(), 'cb-modern-reference-'));
const report = { schemaVersion: '1.1', scannerVersion: '0.1.0', scannerBuild: 'a'.repeat(64),
  policyVersion: '0.6.1', policyBaseVersion: '0.6.1', policySha256: null, findings: [],
  operations: [{ file: 'reference-private-source.js', line: 1, column: 1, library: 'node:crypto',
    method: 'sign', purpose: 'signature', algorithm: 'Ed25519', confidence: 'static-call', status: 'review' }],
  coverage: { truncated: false }, inventory: { dependencies: [], resolved: [], warnings: [] } };
const { worklist, snapshot } = prepareMigrationReview(report);
const results = [];
function payload(response) {
  assert.equal(response.content.length, 1);
  assert.equal(response.content[0].type, 'text');
  return JSON.parse(response.content[0].text);
}
try {
  await writeFile(join(root, 'plan.json'), JSON.stringify({ ...report, worklist, reviewSnapshot: snapshot }));
  await writeFile(join(root, 'after.json'), JSON.stringify({ ...report, operations: [] }));
  await mkdir(join(root, 'project'));
  await writeFile(join(root, 'project', 'scan-private-marker.ts'),
    "import { createHash } from 'node:crypto'; createHash('sha256');");
  for (const [mode, era] of [[{ pin: '2026-07-28' }, 'modern'], ['auto', 'modern'], ['legacy', 'legacy']]) {
    const checks = [];
    const client = new Client({ name: 'cryptobridge-modern-reference', version: '1.0.0' },
      { versionNegotiation: { mode, probe: { timeoutMs: 5000, maxRetries: 0 } } });
    const transport = new StdioClientTransport({ command: process.execPath,
      args: [entry, '--workspace', root, '--report', 'reference-1=plan.json', '--report', 'reference-2=after.json'], stderr: 'pipe' });
    try {
      await client.connect(transport);
      assert.equal(client.getProtocolEra(), era);
      assert.equal(client.getServerVersion().name, 'cryptobridge-local');
      assert.equal(client.getServerVersion().version, toolkit.version);
      checks.push('connect');
      const listed = await client.listTools();
      assert.deepEqual(listed.tools.map(tool => tool.name), ['get_capabilities', 'plan_migration', 'compare_reports', 'check_policy']);
      assert.ok(listed.tools.every(tool => tool.annotations.readOnlyHint === true));
      checks.push('list-tools');
      const caps = payload(await client.callTool({ name: 'get_capabilities', arguments: {} }));
      assert.equal(caps.protocolVersions.includes('2026-07-28'), era === 'modern');
      assert.equal(caps.executionAuthorized, false);
      checks.push('capabilities');
      const review = await client.callTool({ name: 'plan_migration', arguments: { reportId: 'reference-1' } });
      assert.notEqual(review.isError, true);
      assert.equal(payload(review).status, 'available');
      assert.equal(payload(review).operations.groups, 1);
      assert.equal(payload(review).executionAuthorized, false);
      for (const marker of ['reference-private-source.js', 'Ed25519', root, snapshot.evidenceSha256]) {
        assert.equal(JSON.stringify(review).includes(marker), false);
      }
      checks.push('registered-summary');
      const missing = await client.callTool({ name: 'plan_migration', arguments: { reportId: 'unregistered' } });
      assert.equal(missing.isError, true);
      assert.equal(payload(missing).status, 'unavailable');
      checks.push('unregistered-summary');
      await assert.rejects(client.callTool({ name: 'plan_migration', arguments: { reportId: '../plan.json' } }));
      checks.push('reject-path');
      await assert.rejects(client.callTool({ name: 'scan_project', arguments: { projectId: 'source-1' } }));
      checks.push('scan-disabled');
      const comparison = await client.callTool({ name: 'compare_reports',
        arguments: { beforeId: 'reference-1', afterId: 'reference-2' } });
      assert.notEqual(comparison.isError, true);
      assert.equal(payload(comparison).status, 'available');
      assert.deepEqual(payload(comparison).operations, { changedGroups: 1, addedOccurrences: 0, removedOccurrences: 1 });
      assert.equal(payload(comparison).securityRegressionEstablished, false);
      assert.equal(payload(comparison).executionAuthorized, false);
      for (const marker of ['reference-private-source.js', 'Ed25519', root, snapshot.evidenceSha256]) {
        assert.equal(JSON.stringify(comparison).includes(marker), false);
      }
      checks.push('registered-comparison');
      const absent = await client.callTool({ name: 'compare_reports',
        arguments: { beforeId: 'reference-1', afterId: 'unregistered' } });
      assert.equal(absent.isError, true);
      assert.equal(payload(absent).status, 'unavailable');
      checks.push('unregistered-comparison');
      await assert.rejects(client.callTool({ name: 'compare_reports',
        arguments: { beforeId: '../plan.json', afterId: 'reference-2' } }));
      checks.push('reject-comparison-path');
      await assert.rejects(client.callTool({ name: 'compare_reports',
        arguments: { beforeId: 'reference-1', afterId: 'reference-1' } }));
      checks.push('reject-identical-comparison-ids');
      const checked = await client.callTool({ name: 'check_policy', arguments: { reportId: 'reference-1' } });
      assert.notEqual(checked.isError, true);
      assert.equal(payload(checked).status, 'available');
      assert.equal(payload(checked).policySource, 'built-in');
      assert.equal(payload(checked).outcome, 'inconclusive');
      assert.equal(payload(checked).reportAuthenticityVerified, false);
      assert.equal(payload(checked).sourceRevalidated, false);
      assert.equal(payload(checked).executionAuthorized, false);
      for (const marker of ['reference-private-source.js', 'Ed25519', root, snapshot.evidenceSha256]) {
        assert.equal(JSON.stringify(checked).includes(marker), false);
      }
      checks.push('registered-policy');
      const missingPolicyReport = await client.callTool({ name: 'check_policy', arguments: { reportId: 'unregistered' } });
      assert.equal(missingPolicyReport.isError, true);
      assert.equal(payload(missingPolicyReport).status, 'unavailable');
      checks.push('unregistered-policy-report');
      await assert.rejects(client.callTool({ name: 'check_policy', arguments: { reportId: '../plan.json' } }));
      checks.push('reject-policy-report-path');
      await assert.rejects(client.callTool({ name: 'check_policy', arguments: { reportId: 'reference-1', policyPath: 'policy.json' } }));
      checks.push('reject-caller-policy-selection');
      assert.equal(payload(await client.callTool({ name: 'get_capabilities', arguments: {} })).cbomExport, false);
      await assert.rejects(client.callTool({ name: 'export_cbom', arguments: { reportId: 'reference-1' } }));
      checks.push('cbom-disabled');
      assert.equal((await client.listTools()).tools.length, 4);
      checks.push('list-after-errors');
    } finally {
      await client.close();
    }
    checks.push('close');
    const cbomClient = new Client({ name: 'cryptobridge-modern-cbom-reference', version: '1.0.0' },
      { versionNegotiation: { mode, probe: { timeoutMs: 5000, maxRetries: 0 } } });
    const cbomTransport = new StdioClientTransport({ command: process.execPath,
      args: [entry, '--workspace', root, '--report', 'reference-1=plan.json', '--report', 'reference-2=after.json',
        '--allow-cbom', 'reference-1'], stderr: 'pipe' });
    try {
      await cbomClient.connect(cbomTransport);
      assert.deepEqual((await cbomClient.listTools()).tools.map(tool => tool.name),
        ['get_capabilities', 'plan_migration', 'compare_reports', 'check_policy', 'export_cbom']);
      assert.equal(payload(await cbomClient.callTool({ name: 'get_capabilities', arguments: {} })).cbomExport, true);
      checks.push('cbom-enabled');
      const exported = await cbomClient.callTool({ name: 'export_cbom', arguments: { reportId: 'reference-1' } });
      const value = payload(exported);
      assert.notEqual(exported.isError, true);
      assert.equal(value.status, 'available');
      assert.equal(value.cbom.bomFormat, 'CycloneDX');
      assert.equal(value.cbom.specVersion, '1.6');
      assert.equal(value.cbom.components[0].name, 'Ed25519');
      assert.equal(Object.hasOwn(value.cbom.components[0], 'evidence'), false);
      assert.equal(value.executionAuthorized, false);
      assert.equal(value.reportAuthenticityVerified, false);
      assert.equal(value.sourceRevalidated, false);
      for (const marker of ['reference-private-source.js', root, snapshot.evidenceSha256, 'a'.repeat(64)]) {
        assert.equal(JSON.stringify(exported).includes(marker), false);
      }
      checks.push('cbom-authorized');
      const denied = await cbomClient.callTool({ name: 'export_cbom', arguments: { reportId: 'reference-2' } });
      const unknown = await cbomClient.callTool({ name: 'export_cbom', arguments: { reportId: 'unregistered' } });
      assert.equal(denied.isError, true);
      assert.equal(unknown.isError, true);
      assert.deepEqual(payload(denied), payload(unknown));
      assert.equal(payload(denied).status, 'unavailable');
      checks.push('cbom-denied');
      await assert.rejects(cbomClient.callTool({ name: 'export_cbom', arguments: { reportId: '../plan.json' } }));
      checks.push('cbom-reject-path');
      await assert.rejects(cbomClient.callTool({ name: 'export_cbom',
        arguments: { reportId: 'reference-1', includeLocations: true } }));
      checks.push('cbom-reject-options');
    } finally {
      await cbomClient.close();
    }
    const scanClient = new Client({ name: 'cryptobridge-scan-reference', version: '1.0.0' },
      { versionNegotiation: { mode, probe: { timeoutMs: 5000, maxRetries: 0 } } });
    const scanTransport = new StdioClientTransport({ command: process.execPath,
      args: [entry, '--workspace', root, '--project', 'source-1=project'], stderr: 'pipe' });
    try {
      await scanClient.connect(scanTransport);
      assert.deepEqual((await scanClient.listTools()).tools.map(tool => tool.name),
        ['get_capabilities', 'scan_project']);
      const caps = payload(await scanClient.callTool({ name: 'get_capabilities', arguments: {} }));
      assert.equal(caps.sourceScanning, true);
      assert.equal(caps.cbomExport, false);
      assert.equal(caps.reportSummaries, false);
      assert.equal(caps.reportComparison, false);
      assert.equal(caps.reportPolicyChecks, false);
      checks.push('scan-enabled');
      await assert.rejects(scanClient.callTool({ name: 'plan_migration', arguments: { reportId: 'reference-1' } }));
      checks.push('scan-only-denies-report');
      const scanned = await scanClient.callTool({ name: 'scan_project', arguments: { projectId: 'source-1' } });
      const value = payload(scanned);
      assert.notEqual(scanned.isError, true);
      assert.equal(value.status, 'available');
      assert.equal(value.counts.staticOperations, 1);
      assert.equal(value.outcome, 'inconclusive');
      assert.equal(value.executionAuthorized, false);
      assert.equal(value.policyEvaluated, false);
      for (const marker of [root, 'scan-private-marker', 'SHA-256']) {
        assert.equal(JSON.stringify(scanned).includes(marker), false);
      }
      checks.push('scan-authorized');
      const denied = await scanClient.callTool({ name: 'scan_project', arguments: { projectId: 'reference-1' } });
      const unknown = await scanClient.callTool({ name: 'scan_project', arguments: { projectId: 'unknown' } });
      assert.equal(denied.isError, true);
      assert.equal(unknown.isError, true);
      assert.deepEqual(payload(denied), payload(unknown));
      assert.equal(payload(denied).status, 'unavailable');
      checks.push('scan-denied');
      await assert.rejects(scanClient.callTool({ name: 'scan_project', arguments: { projectId: '../project' } }));
      checks.push('scan-reject-path');
      await assert.rejects(scanClient.callTool({ name: 'scan_project',
        arguments: { projectId: 'source-1', path: root } }));
      checks.push('scan-reject-options');
    } finally {
      await scanClient.close();
    }
    results.push({ mode, era, checks });
  }
  const evidence = { sdk: manifest.name, sdkVersion: manifest.version, node: process.version,
    revision: process.env.GITHUB_SHA ?? null, lockSha256: lock.sha256,
    packageCount: lock.packageCount, resolution: 'locked', target,
    ...(archiveSha256 ? { archiveSha256 } : {}), results, status: 'passed' };
  await writeFile(output, JSON.stringify(evidence, null, 2) + '\n');
  console.log(JSON.stringify(evidence));
} finally {
  await rm(root, { recursive: true, force: true });
}
