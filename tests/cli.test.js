import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, writeFile, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

import { verifyMigrationReview } from '../packages/migration/snapshot.js';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));

test('CLI executable preserves its first-line interpreter directive', async () => {
  const source = await readFile(cli, 'utf8');
  assert.match(source, /^#!\/usr\/bin\/env node\r?\n/);
  const result = spawnSync(process.execPath, ['--check', cli], { encoding: 'utf8', timeout: 30000 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
});

function run(...args) {
  const result = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 30000 });
  if (result.error) throw result.error;
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

test('CLI distinguishes policy violations, incomplete scans and lexical evidence', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-cli-'));
  try {
    await writeFile(join(root, 'package.json'), '{}');
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'test-1', statuses: { MD5: 'blocked' } }));
    const source = join(root, 'auth.js');
    await writeFile(source, "const example = 'MD5';");
    const lexical = run('check', root, '--policy', policy);
    assert.equal(lexical.code, 2);
    assert.equal(JSON.parse(lexical.stdout).check.mode, 'strict');
    assert.equal(run('check', root, '--policy', policy, '--investigative').code, 0);
    assert.equal(JSON.parse(lexical.stdout).blockedOperations.length, 0);
    await writeFile(source, "import { createHash } from 'node:crypto'; createHash('md5');");
    const blocked = run('check', root, '--policy', policy);
    assert.equal(blocked.code, 1);
    assert.equal(JSON.parse(blocked.stdout).blockedOperations.length, 1);
    await writeFile(join(root, 'broken.js'), 'const x = ;');
    const incomplete = run('check', root, '--policy', policy);
    assert.equal(incomplete.code, 1);
    assert.equal(JSON.parse(incomplete.stdout).check.incomplete, true);
    assert.equal(JSON.parse(incomplete.stdout).semanticSkipped.length, 1);
    assert.equal(run('check', root).code, 3);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('CLI produces usable scan, plan, CBOM and diff reports', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-cli-'));
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'auth.js'), "import { createHash } from 'node:crypto'; createHash('sha256');");
    const scan = run('scan', root);
    assert.equal(scan.code, 0);
    const report = join(root, 'report.json');
    await writeFile(report, scan.stdout);
    const plan = run('plan', root);
    assert.equal(plan.code, 0);
    const prepared = JSON.parse(plan.stdout);
    assert.equal(prepared.worklist.operations[0].algorithm, 'SHA-256');
    assert.equal(prepared.reviewSnapshot.status, 'bound');
    assert.equal(prepared.reviewSnapshot.provenance, 'reported');
    assert.equal(verifyMigrationReview(prepared, prepared.worklist, prepared.reviewSnapshot), true);
    prepared.worklist.review.executionAuthorized = true;
    assert.equal(verifyMigrationReview(prepared, prepared.worklist, prepared.reviewSnapshot), false);
    const cbom = run('cbom', report);
    assert.equal(cbom.code, 0);
    assert.equal(JSON.parse(cbom.stdout).components[0].name, 'SHA-256');
    const diff = run('diff', report, report);
    assert.equal(diff.code, 0, diff.stderr || diff.stdout);
    const comparison = JSON.parse(diff.stdout);
    assert.deepEqual(comparison.operationChanges, []);
    assert.deepEqual(comparison.warnings, []);
    assert.deepEqual(comparison.scopeWarnings, [
      'before report includes configuration files without full semantic analysis',
      'after report includes configuration files without full semantic analysis'
    ]);
    const limited = join(root, 'limited.json');
    const original = JSON.parse(scan.stdout);
    await writeFile(limited, JSON.stringify({ ...original, unsupportedFiles: [...original.unsupportedFiles, { file: 'app.vue', extension: '.vue', kind: 'source-format' }] }));
    const incomplete = run('diff', report, limited);
    assert.equal(incomplete.code, 2, incomplete.stderr);
    assert.deepEqual(JSON.parse(incomplete.stdout).warnings, ['after report has incomplete or unknown coverage']);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('strict checks distinguish uncertainty from a confirmed policy violation', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-strict-'));
  try {
    const policy = join(root, 'policy.json');
    const source = join(root, 'app.js');
    await writeFile(policy, JSON.stringify({ version: 'test', statuses: { MD5: 'blocked' } }));
    const check = (...flags) => run('check', root, '--policy', policy, ...flags);
    await writeFile(source, "import { createHash } from 'node:crypto'; createHash('sha256');");
    assert.equal(check('--strict').code, 0);
    await writeFile(source, "import { createHash } from 'node:crypto'; createHash(process.env.HASH);");
    assert.equal(check().code, 2);
    assert.equal(check('--investigative').code, 0);
    assert.equal(JSON.parse(check('--investigative').stdout).check.mode, 'investigative');
    const unknown = check('--strict');
    assert.equal(unknown.code, 2);
    assert.equal(JSON.parse(unknown.stdout).check.unresolvedOperations, 1);
    await writeFile(source, "const name = 'MD5';");
    const lexical = check('--strict');
    assert.equal(lexical.code, 2);
    assert.deepEqual(JSON.parse(lexical.stdout).check.lexicalOnlyFamilies, ['MD5']);
    await writeFile(source, "import { createHash } from 'node:crypto'; createHash('md5');");
    assert.equal(check('--strict').code, 1);
    await writeFile(join(root, 'broken.js'), 'const x = ;');
    const blocked = check('--strict');
    assert.equal(blocked.code, 1);
    assert.equal(JSON.parse(blocked.stdout).check.incomplete, true);
    assert.equal(check('--strict', '--strict').code, 3);
    assert.equal(check('--strict', '--investigative').code, 3);
    assert.equal(run('scan', root, '--strict').code, 2);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('review G-03 blocks inline CommonJS hashes under an explicit policy', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-inline-require-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'test', statuses: { MD5: 'blocked' } }));
    await writeFile(join(root, 'app.cjs'), "require('crypto').createHash('md5');");
    for (const flags of [[], ['--strict']]) {
      const result = run('check', root, '--policy', policy, ...flags);
      assert.equal(result.code, 1, result.stderr);
      assert.equal(JSON.parse(result.stdout).blockedOperations.length, 1);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('review CB-02 blocks a configured legacy cipher or PBKDF2 digest', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-native-policy-'));
  try {
    await writeFile(join(root, 'package.json'), '{}');
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'test', statuses: { '3DES': 'blocked', MD5: 'blocked' } }));
    await writeFile(join(root, 'app.js'), "const c = require('crypto'); c.createCipheriv('des-ede3-cbc', k, iv); c.pbkdf2Sync(p,s,1,16,'md5');");
    const result = run('check', root, '--policy', policy, '--strict');
    assert.equal(result.code, 1, result.stderr);
    assert.deepEqual(JSON.parse(result.stdout).blockedOperations.map(x => x.algorithm), ['3DES', 'MD5']);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('review CB-03 blocks explicit unsigned JWT configuration using the base policy', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-jwt-policy-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'test', statuses: {} }));
    await writeFile(join(root, 'app.js'), "import jwt from 'jsonwebtoken'; jwt.verify(t, k, { algorithms: ['none', 'HS256'] });");
    const result = run('check', root, '--policy', policy, '--strict');
    assert.equal(result.code, 1, result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.blockedOperations[0].algorithm, 'none');
    assert.equal(report.blockedOperations[0].algorithmRole, 'allowlist');
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('review CB-06 makes unreviewed source formats inconclusive at the policy gate', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-scope-gate-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'test', statuses: { MD5: 'blocked' } }));
    await writeFile(join(root, 'app.vue'), "<template><p>{{ value }}</p></template><script>require('crypto').createHash('md5');</script>");
    const result = run('check', root, '--policy', policy);
    assert.equal(result.code, 2, result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.check.incomplete, true);
    assert.equal(report.check.scopeLimited, true);
    assert.equal(report.coverage.unsupportedSources, 1);
    const scoped = run('check', root, '--policy', policy, '--exclude', 'app.vue');
    assert.equal(scoped.code, 0, scoped.stderr);
    assert.equal(JSON.parse(scoped.stdout).check.scopeLimited, true);
    await writeFile(join(root, 'app.vue'), "<template><p>example</p></template><script>require('crypto').createHash('md5');</script>");
    const definite = run('check', root, '--policy', policy);
    assert.equal(definite.code, 1, definite.stderr);
    assert.equal(JSON.parse(definite.stdout).check.incomplete, true);
    assert.equal(JSON.parse(definite.stdout).blockedOperations[0].algorithm, 'MD5');
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('review CB-10 base policy blocks weak signatures without treating generic checksums as signatures', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-context-gate-'));
  try {
    const policy = join(root, 'policy.json');
    const file = join(root, 'app.js');
    await writeFile(policy, JSON.stringify({ version: 'fixture', statuses: {} }));
    await writeFile(file, "import {createHash} from 'node:crypto'; createHash('md5');");
    assert.equal(run('check', root, '--policy', policy).code, 0);
    await writeFile(file, "import {createSign} from 'node:crypto'; createSign('sha1');");
    const blocked = run('check', root, '--policy', policy);
    assert.equal(blocked.code, 1, blocked.stderr);
    assert.equal(JSON.parse(blocked.stdout).blockedOperations[0].policyContext, 'signature-digest');
    await writeFile(policy, JSON.stringify({ version: 'fixture-override', statuses: { 'SHA-1': 'review' } }));
    assert.equal(run('check', root, '--policy', policy).code, 0);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('review CB-14 definite policy block dominates a possible blocked candidate', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-mixed-evidence-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'fixture', statuses: { MD5: 'blocked' } }));
    await writeFile(join(root, 'app.js'), "import { createHash } from 'node:crypto'; let name = 'sha256'; if (flag) { name = 'md5'; } else { name = 'sha256'; } createHash(name); createHash('md5');");
    const result = run('check', root, '--policy', policy, '--strict');
    assert.equal(result.code, 1, result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.check.outcome, 'blocked');
    assert.equal(report.blockedOperations.length, 1);
    assert.equal(report.possibleBlockedOperations.length, 1);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('entry-budget exhaustion cannot produce a successful policy gate', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-entry-gate-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'fixture', statuses: { MD5: 'blocked' } }));
    const source = join(root, 'a.js');
    await writeFile(source, "require('crypto').createHash('sha256');");
    await writeFile(join(root, 'z.js'), "require('crypto').createHash('md5');");
    const check = (...flags) => run('check', root, '--policy', policy, ...flags);
    for (const mode of ['--strict', '--investigative']) {
      const result = check(mode, '--max-entries', '1');
      assert.equal(result.code, 2, result.stderr);
      const report = JSON.parse(result.stdout);
      assert.equal(report.coverage.entryLimitReached, true);
      assert.equal(report.check.outcome, 'inconclusive');
      assert.equal(report.check.incomplete, true);
    }
    await writeFile(source, "require('crypto').createHash('md5');");
    const blocked = check('--max-entries', '1');
    assert.equal(blocked.code, 1, blocked.stderr);
    assert.equal(JSON.parse(blocked.stdout).check.incomplete, true);
    for (const value of ['0', '50001', '1.5', '-1']) assert.equal(check('--max-entries', value).code, 3);
    assert.equal(check('--max-entries', '1', '--max-entries', '2').code, 3);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('an incomplete directory listing cannot pass either policy mode', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-enumeration-gate-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'fixture', statuses: { MD5: 'blocked' } }));
    await writeFile(join(root, 'a.js'), "require('crypto').createHash('md5');");
    const check = (...flags) => run('check', root, '--policy', policy, ...flags);
    for (const mode of ['--strict', '--investigative']) {
      const result = check(mode, '--max-enumerated-entries', '1');
      assert.equal(result.code, 2, result.stderr);
      const report = JSON.parse(result.stdout);
      assert.equal(report.coverage.enumerationLimitReached, true);
      assert.equal(report.check.incomplete, true);
      assert.equal(report.check.outcome, 'inconclusive');
    }
    assert.equal(check('--max-enumerated-entries', '2').code, 1);
    for (const value of ['0', '50001', '1.5', '-1']) assert.equal(check('--max-enumerated-entries', value).code, 3);
    assert.equal(check('--max-enumerated-entries', '1', '--max-enumerated-entries', '2').code, 3);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('partial Yarn lockfile evidence cannot clear a policy gate', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-yarn-gate-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'fixture', statuses: { MD5: 'blocked' } }));
    await writeFile(join(root, 'package.json'), JSON.stringify({ dependencies: { jose: '^5.0.0' } }));
    await writeFile(join(root, 'yarn.lock'), '# yarn lockfile v1\n\njose@^5.0.0:\n  version "5.1.2"\n');
    const source = join(root, 'app.js');
    await writeFile(source, "require('crypto').createHash('sha256');");
    for (const mode of ['--strict', '--investigative']) {
      const result = run('check', root, '--policy', policy, mode);
      assert.equal(result.code, 2, result.stderr);
      const report = JSON.parse(result.stdout);
      assert.equal(report.check.incomplete, true);
      assert.equal(report.check.outcome, 'inconclusive');
      assert.equal(report.inventory.lockfilePackages[0].name, 'jose');
      assert.equal(report.inventory.graph, null);
    }
    await writeFile(source, "require('crypto').createHash('md5');");
    const blocked = run('check', root, '--policy', policy);
    assert.equal(blocked.code, 1, blocked.stderr);
    assert.equal(JSON.parse(blocked.stdout).check.incomplete, true);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('partial pnpm package evidence cannot clear a policy gate', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-pnpm-gate-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'fixture', statuses: { MD5: 'blocked' } }));
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\npackages:\n  jose@5.1.2: {}\nsnapshots:\n  jose@5.1.2: {}\n");
    const source = join(root, 'app.js');
    await writeFile(source, "require('crypto').createHash('sha256');");
    for (const mode of ['--strict', '--investigative']) {
      const result = run('check', root, '--policy', policy, mode);
      assert.equal(result.code, 2, result.stderr);
      const report = JSON.parse(result.stdout);
      assert.equal(report.check.outcome, 'inconclusive');
      assert.equal(report.inventory.lockfilePackages[0].file, 'pnpm-lock.yaml');
      assert.equal(report.inventory.graph, null);
    }
    await writeFile(source, "require('crypto').createHash('md5');");
    assert.equal(run('check', root, '--policy', policy).code, 1);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('Yarn Modern partial evidence cannot clear either policy mode', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-yarn-modern-gate-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'fixture', statuses: { MD5: 'blocked' } }));
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'yarn.lock'), '__metadata:\n  version: 8\n\n"jose@npm:^5.0.0":\n  version: 5.1.2\n  resolution: "jose@npm:5.1.2"\n  languageName: node\n  linkType: hard\n');
    const source = join(root, 'app.js');
    await writeFile(source, "require('crypto').createHash('sha256');");
    for (const mode of ['--strict', '--investigative']) {
      const result = run('check', root, '--policy', policy, mode);
      assert.equal(result.code, 2, result.stderr);
      const report = JSON.parse(result.stdout);
      assert.equal(report.check.outcome, 'inconclusive');
      assert.equal(report.inventory.lockfilePackages[0].name, 'jose');
    }
    await writeFile(source, "require('crypto').createHash('md5');");
    assert.equal(run('check', root, '--policy', policy).code, 1);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('Bun text lockfile partial coverage cannot clear either policy mode', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-bun-gate-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'fixture', statuses: { MD5: 'blocked' } }));
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'bun.lock'), '{"lockfileVersion":1,"packages":{"jose":["jose@5.1.2","",{},"sha512-test"],},}');
    const source = join(root, 'app.js');
    await writeFile(source, "require('crypto').createHash('sha256');");
    for (const mode of ['--strict', '--investigative']) {
      const result = run('check', root, '--policy', policy, mode);
      assert.equal(result.code, 2, result.stderr);
      const report = JSON.parse(result.stdout);
      assert.equal(report.check.outcome, 'inconclusive');
      assert.equal(report.inventory.lockfilePackages[0].file, 'bun.lock');
    }
    await writeFile(source, "require('crypto').createHash('md5');");
    assert.equal(run('check', root, '--policy', policy).code, 1);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('Bun v2 package-only evidence cannot clear either policy mode', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-bun-v2-gate-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'fixture', statuses: { MD5: 'blocked' } }));
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'bun.lock'), JSON.stringify({ lockfileVersion: 2, packages: { jose: ['jose@5.1.2', '', {}, 'sha512-' + Buffer.alloc(64).toString('base64')] } }));
    const source = join(root, 'app.js');
    await writeFile(source, "require('crypto').createHash('sha256');");
    for (const mode of ['--strict', '--investigative']) {
      const result = run('check', root, '--policy', policy, mode);
      assert.equal(result.code, 2, result.stderr);
      const report = JSON.parse(result.stdout);
      assert.equal(report.check.outcome, 'inconclusive');
      assert.equal(report.inventory.lockfilePackages[0].file, 'bun.lock');
      assert.equal(report.inventory.lockfileGraphs, undefined);
      assert.deepEqual(report.inventory.resolved, []);
    }
    await writeFile(source, "require('crypto').createHash('md5');");
    assert.equal(run('check', root, '--policy', policy).code, 1);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('CLI operation budget remains explicit and fail-closed in both check modes', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-operation-gate-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'fixture', statuses: { MD5: 'blocked' } }));
    await writeFile(join(root, 'package.json'), '{}');
    const first = join(root, 'a.js');
    await writeFile(first, "require('crypto').createHash('sha256');");
    await writeFile(join(root, 'z.js'), "require('crypto').createHash('md5');");
    const check = (...flags) => run('check', root, '--policy', policy, ...flags);
    for (const mode of ['--strict', '--investigative']) {
      const limited = check(mode, '--max-operations', '1');
      assert.equal(limited.code, 2, limited.stderr);
      const report = JSON.parse(limited.stdout);
      assert.equal(report.coverage.truncated, true);
      assert.equal(report.check.incomplete, true);
      assert.equal(report.check.outcome, 'inconclusive');
      assert.equal(report.operations.length, 1);
      assert.equal(check(mode, '--max-operations', '2').code, 1);
    }
    await writeFile(first, "require('crypto').createHash('md5');");
    const blocked = check('--max-operations', '1');
    assert.equal(blocked.code, 1, blocked.stderr);
    assert.equal(JSON.parse(blocked.stdout).check.incomplete, true);
    for (const value of ['0', '50001', '1.5', '-1']) assert.equal(check('--max-operations', value).code, 3);
    assert.equal(check('--max-operations', '1', '--max-operations', '2').code, 3);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('a source rejected by the reader cannot clear either policy mode', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-reader-gate-'));
  try {
    const policy = join(root, 'policy.json');
    const source = join(root, 'app.js');
    await writeFile(policy, JSON.stringify({ version: 'fixture', statuses: { MD5: 'blocked' } }));
    await writeFile(source, "require('crypto').createHash('md5');");
    for (const mode of ['--strict', '--investigative']) {
      assert.equal(run('check', root, '--policy', policy, mode).code, 1);
    }
    await writeFile(source, Buffer.alloc(1024 * 1024 + 1, 32));
    for (const mode of ['--strict', '--investigative']) {
      const result = run('check', root, '--policy', policy, mode);
      assert.equal(result.code, 2, result.stderr);
      const report = JSON.parse(result.stdout);
      assert.ok(report.skipped.includes('app.js'));
      assert.equal(report.check.incomplete, true);
      assert.equal(report.check.outcome, 'inconclusive');
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('shared processing budget cannot produce a clean policy outcome when inventory expires', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-inventory-gate-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'fixture', statuses: { MD5: 'blocked' } }));
    await writeFile(join(root, 'package.json'), '{}');
    for (const mode of ['--strict', '--investigative']) {
      const result = run('check', root, '--policy', policy, mode, '--max-duration-ms', '1');
      assert.equal(result.code, 2, result.stderr);
      const report = JSON.parse(result.stdout);
      assert.equal(report.inventory.incomplete, true);
      assert.equal(report.check.incomplete, true);
      assert.equal(report.check.outcome, 'inconclusive');
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('RV-01 CLI deadline sweep retains reports and prioritizes observed violations', { timeout: 120000 }, async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-inventory-startup-gate-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, JSON.stringify({ version: 'fixture', statuses: { MD5: 'blocked' } }));
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'app.js'), "import { createHash } from 'node:crypto'; createHash('md5');");
    for (const mode of ['--strict', '--investigative']) {
      for (const budget of [60, 140, 180, 200, 240, 280, 400, 30000]) {
        const result = run('check', root, '--policy', policy, mode, '--max-duration-ms', String(budget));
        assert.ok([1, 2].includes(result.code), JSON.stringify({ mode, budget, code: result.code, stderr: result.stderr }));
        const report = JSON.parse(result.stdout);
        if (report.blockedOperations.length) {
          assert.equal(result.code, 1);
          assert.equal(report.check.outcome, 'blocked');
        } else {
          assert.equal(result.code, 2);
          assert.equal(report.check.incomplete, true);
          assert.equal(report.check.outcome, 'inconclusive');
        }
        if (report.inventory.incomplete) assert.equal(report.check.incomplete, true);
        if (budget === 30000) assert.equal(report.blockedOperations.length, 1);
      }
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('CLI help and version aliases succeed and explicit policy diagnostics remain fail-closed', async () => {
  const manifest = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  for (const flag of ['--version', '-v']) {
    const result = run(flag);
    assert.equal(result.code, 0);
    assert.equal(result.stdout.trim(), manifest.version);
    assert.equal(result.stderr, '');
  }
  for (const flag of ['--help', '-h']) {
    const result = run(flag);
    assert.equal(result.code, 0);
    assert.match(result.stdout, /explicit --policy file/);
    assert.equal(result.stderr, '');
    assert.notEqual(run(flag, 'unexpected').code, 0);
  }
  const missing = run('check', '.');
  assert.equal(missing.code, 3);
  assert.equal(missing.stdout, '');
  assert.match(missing.stderr, /requires an explicit --policy file/);
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-pilot-policy-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, '{"version":"test","statuses":{"SHA-256":"secret-invalid-value"}}');
    const invalid = run('check', root, '--policy', policy);
    assert.equal(invalid.code, 3);
    assert.match(invalid.stderr, /valid version and statuses/);
    assert.doesNotMatch(invalid.stderr, /secret-invalid-value/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('CBOM and diff accept one leading UTF-8 BOM and retain unresolved algorithm coverage', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-pilot-bom-'));
  try {
    await writeFile(join(root, 'package.json'), '{}');
    await writeFile(join(root, 'app.js'), "const jws = require('jws'); jws.verify(token, dynamic, key);");
    const scan = run('scan', root);
    assert.equal(scan.code, 0);
    const report = join(root, 'report.json');
    await writeFile(report, '\uFEFF' + scan.stdout, 'utf8');
    const bom = run('cbom', report, '--include-candidate-components');
    assert.equal(bom.code, 2);
    assert.equal(bom.stderr, '');
    const value = JSON.parse(bom.stdout);
    assert.deepEqual(value.components, []);
    const props = Object.fromEntries(value.properties.map(p => [p.name, p.value]));
    assert.equal(props['cryptobridge:static-operations'], '1');
    assert.equal(props['cryptobridge:resolved-operations'], '0');
    assert.equal(props['cryptobridge:unresolved-operations'], '1');
    assert.equal(props['cryptobridge:algorithm-coverage'], 'unresolved operations retained');
    const xml = run('cbom', report, '--xml');
    assert.equal(xml.code, 2);
    assert.match(xml.stdout, /name="cryptobridge:unresolved-operations">1</);
    assert.equal(run('diff', report, report).code, 0);
    await writeFile(report, '\uFEFF\uFEFF' + scan.stdout);
    assert.equal(run('cbom', report).stdout, '');
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
