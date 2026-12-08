import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openScope } from '../packages/core/read-source.js';
import { scanRestricted } from '../packages/scanner/scan.js';
import { summarizeRestrictedScan } from '../packages/agents/scan-summary.js';
import { unavailable } from '../packages/agents/workspace.js';

function fixture() {
  return {
    findings: [{ confidence: 'lexical', file: 'private.js', algorithm: 'secret-marker' }],
    operations: [
      { confidence: 'static-call', algorithm: 'secret-marker', file: 'private.js',
        parameters: { privateValue: 'secret-marker' }, wrapperTrace: [{ file: 'private.js' }] },
      { confidence: 'static-call', algorithm: null, possibleAlgorithms: ['secret-marker'],
        possibleAlgorithmsIncomplete: true, method: 'secret-marker' }
    ],
    skipped: ['private.js'], semanticSkipped: [{ file: 'private.js', reason: 'secret-marker' }],
    lexicalSkipped: [], scopeExclusions: [{ path: 'private.js', reason: 'secret-marker' }],
    unsupportedFiles: [{ file: 'private.js', kind: 'secret-marker' }],
    coverage: { filesRead: 2, filesParsed: 1, entriesVisited: 5, entriesEnumerated: 5,
      excludedDirectories: 0, symbolicLinks: 0, unsupportedSources: 1, configurationFiles: 0,
      otherFiles: 0, sourceBytes: 128, truncated: false, timeLimitReached: false,
      entryLimitReached: false, enumerationLimitReached: false,
      resolver: { publicSpkiContextLimitHits: 0, publicSpkiScanLimitHits: 0 } }
  };
}

test('scan projection returns only fixed fields, bounded counts and conservative outcome', () => {
  const result = summarizeRestrictedScan(fixture());
  assert.equal(result.status, 'available');
  assert.equal(result.outcome, 'inconclusive');
  assert.deepEqual(result.counts, { lexicalIndicators: 1, staticOperations: 2,
    unresolvedOperations: 1, operationsWithAlternatives: 1, operationsWithIncompleteAlternatives: 1 });
  assert.equal(result.coverage.analysisIncomplete, true);
  assert.equal(result.coverage.scopeLimited, true);
  assert.equal(result.executionAuthorized, false);
  assert.equal(result.policyEvaluated, false);
  assert.equal(result.sourceSnapshotAuthenticated, false);
  const serialized = JSON.stringify(result);
  for (const marker of ['private.js', 'secret-marker', 'privateValue', 'wrapperTrace']) {
    assert.equal(serialized.includes(marker), false);
  }
  assert.ok(Buffer.byteLength(serialized) <= 4096);
});

test('empty observations never imply safe or complete cryptography', () => {
  const scan = fixture();
  for (const name of ['findings', 'operations', 'skipped', 'semanticSkipped', 'lexicalSkipped',
    'scopeExclusions', 'unsupportedFiles']) scan[name] = [];
  for (const name of ['filesRead', 'filesParsed', 'entriesVisited', 'entriesEnumerated',
    'sourceBytes', 'unsupportedSources']) scan.coverage[name] = 0;
  const result = summarizeRestrictedScan(scan);
  assert.equal(result.status, 'available');
  assert.equal(result.outcome, 'inconclusive');
  assert.equal(result.coverage.analysisIncomplete, false);
  assert.equal(result.coverage.scopeLimited, true);
  assert.equal(result.counts.staticOperations, 0);
});

test('all limit flags and SPKI resolver limits remain visible', () => {
  for (const key of ['truncated', 'timeLimitReached', 'entryLimitReached', 'enumerationLimitReached']) {
    const scan = fixture();
    scan.coverage[key] = true;
    const result = summarizeRestrictedScan(scan);
    assert.equal(result.coverage[key], true);
    assert.equal(result.coverage.analysisIncomplete, true);
  }
  for (const key of ['publicSpkiContextLimitHits', 'publicSpkiScanLimitHits']) {
    const scan = fixture();
    scan.coverage.resolver[key] = 1;
    assert.equal(summarizeRestrictedScan(scan).coverage.publicSpkiLimited, true);
  }
});

test('missing, malformed and oversized input fails without reflection', () => {
  for (const scan of [null, {}, { ...fixture(), findings: Array(2049).fill({}) },
    { ...fixture(), operations: [null] }, { ...fixture(), skipped: Array(2050).fill('secret-marker') },
    { ...fixture(), coverage: { ...fixture().coverage, sourceBytes: 2097153 } },
    { ...fixture(), coverage: { ...fixture().coverage, filesParsed: 3 } },
    { ...fixture(), coverage: { ...fixture().coverage, truncated: 'secret-marker' } },
    { ...fixture(), coverage: { ...fixture().coverage, resolver: {} } }]) {
    assert.deepEqual(summarizeRestrictedScan(scan), unavailable());
  }
});

test('maximum evidence counts do not grow the response with evidence size', () => {
  const scan = fixture();
  scan.findings = Array(2048).fill(scan.findings[0]);
  scan.operations = Array(2048).fill(scan.operations[1]);
  const result = summarizeRestrictedScan(scan);
  assert.equal(result.status, 'available');
  assert.equal(result.counts.lexicalIndicators, 2048);
  assert.equal(result.counts.unresolvedOperations, 2048);
  assert.ok(Buffer.byteLength(JSON.stringify(result)) <= 4096);
});

test('actual restricted scan is projected without filenames or raw evidence', async t => {
  const root = await mkdtemp(join(tmpdir(), 'cb-scan-summary-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(join(root, 'secret-marker.js'),
    "import { createHash } from 'node:crypto'; createHash('sha256');");
  await mkdir(join(root, 'credentials'));
  await writeFile(join(root, 'credentials', 'private.js'), 'secret-marker');
  const raw = await scanRestricted(await openScope(root));
  const result = summarizeRestrictedScan(raw);
  assert.equal(result.status, 'available');
  assert.equal(result.counts.staticOperations, raw.operations.length);
  assert.ok(result.counts.staticOperations > 0);
  assert.equal(result.coverage.filesRead, 1);
  assert.ok(result.coverage.excludedEntries > 0);
  assert.equal(JSON.stringify(result).includes('secret-marker'), false);
  assert.equal(JSON.stringify(result).includes('SHA-256'), false);
});
