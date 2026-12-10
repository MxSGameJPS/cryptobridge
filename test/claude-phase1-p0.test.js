import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { evaluate } from '../packages/policy/index.js';
import { blockedOperations } from '../packages/policy/custom.js';
import { toCbom } from '../packages/reports/cbom.js';
import { exportRegisteredCbom } from '../packages/agents/cbom-export.js';
import { validateCbomResponse } from '../packages/agents/cbom-response.js';
import { prepareMigrationReview } from '../packages/migration/snapshot.js';
import { recordMigrationDecision, verifyMigrationArtifacts } from '../packages/migration/decision.js';

const operations = source => analyzeSource('app.mjs', "import { webcrypto } from 'node:crypto';\n" + source).operations;

test('N-01 recognizes bounded literal EC generation and import configurations', () => {
  const result = operations([
    "webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, usages);",
    "const opts = { name: 'ECDH', namedCurve: 'P-384' };",
    "webcrypto.subtle.generateKey(opts, false, usages);",
    "webcrypto.subtle.importKey('spki', bytes, { name: 'ECDSA', namedCurve: 'P-521' }, false, usages);",
    "webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: unknown }, false, usages);",
    "webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256', ...opts2 }, false, usages);",
    "webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'secp256k1' }, false, usages);"
  ].join('\n'));
  assert.deepEqual(result.map(item => item.algorithm), ['P-256', 'P-384', 'P-521', null, null, null]);
  const native = toCbom({ schemaVersion: '1.1', operations: result.slice(0,3) });
  assert.deepEqual(native.components.map(item => item.name).sort(), ['P-256', 'P-384', 'P-521']);
});

test('N-01 closed local awaited EC key provenance and hash policy', () => {
  const result = operations([
    "const { privateKey } = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, usages);",
    "webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-1' }, privateKey, data);",
    "const key = await webcrypto.subtle.importKey('spki', bytes, { name: 'ECDSA', namedCurve: 'P-384' }, false, usages);",
    "webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, data);",
    "webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, unknownKey, data);"
  ].join('\n'));
  assert.deepEqual(result.map(item => item.algorithm), ['P-256', 'P-256', 'P-384', 'P-384', null]);
  assert.equal(result[1].parameters.configuredHash, 'SHA-1');
  assert.equal(blockedOperations(evaluate(result)).length, 1);
  const report = { schemaVersion: '1.1', operations: result.slice(0,2), findings: [],
    coverage: { truncated: false }, scopeExclusions: [], unsupportedFiles: [],
    skipped: [], lexicalSkipped: [], semanticSkipped: [], inventory: { warnings: [] } };
  const minimized = exportRegisteredCbom(report);
  assert.equal(minimized.status, 'available');
  assert.deepEqual(validateCbomResponse(minimized), minimized);
});

test('N-01 declines unknown, escaped or incompatible key provenance', () => {
  const result = operations([
    "const key = await webcrypto.subtle.importKey('spki', bytes, { name: 'ECDSA', namedCurve: 'P-256' }, false, usages);",
    "escape(key);",
    "webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, data);",
    "webcrypto.subtle.deriveBits({ name: 'ECDH', public: peer }, unknownKey, 256);",
    "webcrypto.subtle.sign({ name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' }, unknownKey, data);"
  ].join('\n'));
  assert.deepEqual(result.map(item => item.algorithm), ['P-256', null, null, null]);
});

test('N-02 and N-08 preserve lexical evidence and fail closed on unresolved scope', async t => {
  const root = await mkdtemp(join(tmpdir(), 'cb-p0-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
  const path = join(root, 'app.js');
  const run = (...args) => {
    const r = spawnSync(process.execPath, [cli, 'check', root, ...args], { encoding: 'utf8' });
    assert.ok(r.stdout, r.stderr);
    return { code: r.status, report: JSON.parse(r.stdout) };
  };
  await writeFile(join(root, 'package.json'), '{}');
  await writeFile(path, "// MD5 removed\nimport { createHash } from 'node:crypto'; createHash('sha256');");
  let value = run();
  assert.equal(value.code, 0);
  assert.equal(value.report.check.advisoryCommentFindings, 1);
  assert.equal(value.report.check.gateLexicalFindings, 0);
  assert.ok(value.report.findings.some(item => item.algorithm === 'MD5'));
  await writeFile(path, "eval('createHash(\\'md5\\')');");
  assert.equal(run().code, 2);
  await writeFile(path, "// MD5\nconst broken = ;");
  assert.equal(run().code, 2);
  await writeFile(path, "import { createHash } from 'node:crypto'; createHash('sha256');");
  await mkdir(join(root, 'src', 'node_modules'), { recursive: true });
  await writeFile(join(root, 'src', 'node_modules', 'hidden.js'), "require('crypto').createHash('md5');");
  value = run();
  assert.equal(value.code, 2);
  assert.equal(value.report.check.unreviewedExclusions, 1);
  assert.equal(run('--investigative').code, 2);
  await writeFile(path, "import { createHash } from 'node:crypto'; createHash('md5');");
  const policy = join(root, 'policy.json');
  await writeFile(policy, JSON.stringify({ version: 'p0', statuses: { MD5: 'blocked' } }));
  assert.equal(run('--policy', policy).code, 1);
});

test('N-04 artifact byte verification is explicit and non-authorizing', () => {
  const report = { schemaVersion: '1.1', scannerVersion: '0.1.0', scannerBuild: 'a'.repeat(64),
    policyVersion: '0.6.0', policyBaseVersion: '0.6.0', policySha256: null, findings: [],
    operations: [{ file: 'app.js', line: 1, column: 1, library: 'node:crypto', method: 'sign',
      purpose: 'signature', algorithm: 'Ed25519', confidence: 'static-call', status: 'review' }],
    coverage: { truncated: false }, inventory: { dependencies: [], resolved: [], warnings: [] } };
  const { worklist, snapshot } = prepareMigrationReview(report);
  const supplied = ['test-evidence', 'rollback-plan', 'compatibility-review', 'key-lifecycle-review']
    .map(kind => ({ kind, id: kind, bytes: Buffer.from(kind) }));
  const artifacts = supplied.map(({ kind, id, bytes }) => ({ kind, id, sha256: createHash('sha256').update(bytes).digest('hex') }));
  const record = recordMigrationDecision(report, worklist, snapshot, {
    reviewerId: 'reviewer', reviewedAt: '2026-01-01T00:00:00.000Z', decision: 'recommend-review', artifacts
  });
  const verify = bytes => verifyMigrationArtifacts(report, worklist, snapshot, record, bytes);
  assert.deepEqual(verify(supplied), { status: 'verified', verified: 4, approvalRequired: true, executionAuthorized: false });
  assert.equal(verify(supplied.slice(1)).status, 'unverified');
  assert.equal(verify([supplied[0], ...supplied.slice(0,3)]).status, 'invalid');
  assert.equal(verify([{ ...supplied[0], bytes: Buffer.from('changed') }, ...supplied.slice(1)]).status, 'mismatch');
  assert.equal(verify([{ ...supplied[0], bytes: Buffer.alloc(4 * 1024 * 1024 + 1) }, ...supplied.slice(1)]).status, 'invalid');
  const forged = recordMigrationDecision(report, worklist, snapshot, { reviewerId: 'reviewer',
    reviewedAt: '2026-01-01T00:00:00.000Z', decision: 'recommend-review',
    artifacts: artifacts.map(item => ({ ...item, sha256: '0'.repeat(64) })) });
  assert.equal(verifyMigrationArtifacts(report, worklist, snapshot, forged, supplied).status, 'mismatch');
});
