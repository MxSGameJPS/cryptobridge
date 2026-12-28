import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { scan } from '../packages/scanner/index.js';
import { scanRestricted } from '../packages/scanner/scan.js';
import { openScope } from '../packages/core/read-source.js';
import { summarizeRestrictedScan } from '../packages/agents/scan-summary.js';
import { exportRegisteredCbom } from '../packages/agents/cbom-export.js';
import { summarizePolicyCheck } from '../packages/agents/policy-check.js';
import { prepareMigrationReview } from '../packages/migration/snapshot.js';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const policyPath = fileURLToPath(new URL('../policies/example.json', import.meta.url));
const listed = ['cookie-signature', '@noble/hashes', '@noble/ciphers', '@noble/curves', '@noble/post-quantum',
  '@noble/ed25519', '@noble/secp256k1', 'jwa', 'tweetnacl', '@peculiar/x509', '@peculiar/webcrypto',
  'webcrypto-core', 'hash.js', 'sha.js', 'ssh2', 'md5', 'sha1', 'pkijs', 'bcrypt', 'bcryptjs', 'argon2',
  'web-push', 'elliptic', 'create-hash', 'create-hmac', 'browserify-aes', 'crypto-browserify',
  'libsodium-wrappers', 'libsodium-wrappers-sumo', 'sodium-native', 'node-rsa', 'js-sha256', 'js-sha3',
  'js-sha512', 'otplib', 'speakeasy', 'ethereum-cryptography', 'hash-wasm', 'iron-session', '@hapi/iron',
  'openpgp', 'secp256k1', 'keccak', 'scrypt-js', 'node-jose', 'bip39', 'nostr-tools', 'jwt-simple', 'sjcl',
  'paseto', '@aws-crypto/sha256-js', '@node-rs/argon2', '@node-rs/bcrypt', 'blakejs'];
const libraries = (source, file = 'fixture.js') => analyzeSource(file, source).unsupportedLibraries;

test('every listed library is reported when loaded', () => {
  for (const name of listed) assert.deepEqual(libraries(`require('${name}');`), [name], name);
});

test('each literal runtime load form is reported', () => {
  for (const [file, source] of [
    ['a.mjs', "import bcrypt from 'bcryptjs';"],
    ['a.mjs', "import { hash } from 'bcryptjs';"],
    ['a.mjs', "import * as bcrypt from 'bcryptjs';"],
    ['a.mjs', "import 'bcryptjs';"],
    ['a.ts', "import { type A, hash } from 'bcryptjs';"],
    ['a.ts', "import bcrypt = require('bcryptjs');"],
    ['a.cjs', "const bcrypt = require('bcryptjs');"],
    ['a.cjs', 'function f() { return require(`bcryptjs`); }'],
    ['a.mjs', "await import('bcryptjs');"],
    ['a.mjs', "export * from 'bcryptjs';"],
    ['a.mjs', "export * as bcrypt from 'bcryptjs';"],
    ['a.mjs', "export { hash } from 'bcryptjs';"],
    ['a.ts', "export { type A, hash } from 'bcryptjs';"]
  ]) {
    assert.deepEqual(libraries(source, file), ['bcryptjs'], source);
    assert.deepEqual(analyzeSource(file, source).operations, [], source);
  }
});

test('subpaths count by package name, including unread subpaths of supported libraries', () => {
  for (const [specifier, name] of [
    ['@noble/hashes/utils', '@noble/hashes'], ['argon2/lib', 'argon2'],
    ['crypto-js/core', 'crypto-js'], ['jose/jwt/sign', 'jose'], ['node-forge/lib/x', 'node-forge'],
    ['jsonwebtoken/verify', 'jsonwebtoken'], ['jws/lib/sign-stream', 'jws']
  ]) assert.deepEqual(libraries(`require('${specifier}');`), [name], specifier);
});

test('types, relative paths, similar names, text and unreachable or local loads are not reported', () => {
  for (const [file, source] of [
    ['a.ts', "import type bcrypt from 'bcryptjs';"],
    ['a.ts', "import type { A } from 'bcryptjs';"],
    ['a.ts', "import { type A, type B } from 'bcryptjs';"],
    ['a.ts', "import type bcrypt = require('bcryptjs');"],
    ['a.ts', "export type { A } from 'bcryptjs';"],
    ['a.ts', "export { type A } from 'bcryptjs';"],
    ['a.ts', "let a: import('bcryptjs').A;"],
    ['a.d.ts', "import { A } from 'bcryptjs';"],
    ['a.ts', "declare module 'x' { import { A } from 'bcryptjs'; }"],
    ['a.js', "require('./bcryptjs'); require('../argon2'); require('/web-push');"],
    ['a.js', "require('bcrypt-utils'); require('@noble/hashes-extra'); require('web-push.js');"],
    ['a.js', "// require('bcryptjs')\nconst text = \"require('bcryptjs')\";"],
    ['a.js', "if (false) require('bcryptjs');"],
    ['a.js', "function f(require) { require('bcryptjs'); }"],
    ['a.js', "const require = fake; require('bcryptjs');"],
    ['a.js', "loader.require('bcryptjs'); require(name);"],
    ['a.js', "require('jsonwebtoken'); require('jose'); require('crypto-js'); require('node-forge'); require('jws'); require('crypto');"],
    ['a.js', "require('asn1.js'); require('@peculiar/asn1-schema');"]
  ]) assert.equal(libraries(source, file), undefined, file + ': ' + source);
});

test('libraries are unique, sorted and limited to sixteen', () => {
  assert.deepEqual(libraries("require('web-push'); require('bcryptjs'); require('web-push/x'); import('argon2');"),
    ['argon2', 'bcryptjs', 'web-push']);
  const all = [...listed].reverse().map(name => `require('${name}');`).join('\n');
  assert.deepEqual(libraries(all), [...listed].sort().slice(0, 16));
});

test('a supported operation is retained beside an unsupported library', () => {
  const report = analyzeSource('a.js',
    "const bcrypt = require('bcryptjs'); require('crypto').createHash('md5');");
  assert.deepEqual(report.operations.map(item => item.algorithm), ['MD5']);
  assert.deepEqual(report.unsupportedLibraries, ['bcryptjs']);
});

async function project(files, run) {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-library-'));
  try {
    await writeFile(join(root, 'package.json'), '{"name":"library-fixture","version":"1.0.0","private":true}');
    for (const [name, source] of Object.entries(files)) await writeFile(join(root, name), source);
    await run(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test('scan keeps one entry per file and the earlier reasons take priority', async () => {
  await project({
    'a.js': "require('bcryptjs'); require(name); const crypto = require('crypto'); consume(crypto);",
    'b.js': "require('bcryptjs'); const crypto = require('crypto'); consume(crypto);",
    'c.js': "require('bcryptjs'); require('crypto').createHash('md5');",
    'd.js': "require('./local');"
  }, async root => {
    const result = await scan(root);
    assert.deepEqual(result.semanticSkipped, [
      { file: 'a.js', reason: 'crypto-acquisition-unresolved', libraries: ['bcryptjs'] },
      { file: 'b.js', reason: 'crypto-binding-escape', libraries: ['bcryptjs'] },
      { file: 'c.js', reason: 'crypto-library-unsupported', libraries: ['bcryptjs'] }
    ]);
    assert.equal(result.coverage.filesRead, 5);
    assert.equal(result.coverage.filesParsed, 4);
    assert.deepEqual(result.operations.map(item => item.algorithm), ['MD5']);
  });
});

test('CLI, CBOM and agent consumers accept the marker as incomplete coverage', async () => {
  await project({ 'index.js': "const bcrypt = require('bcryptjs'); bcrypt.hash(value, 10);" }, async root => {
    const entry = { file: 'index.js', reason: 'crypto-library-unsupported', libraries: ['bcryptjs'] };
    const run = args => {
      const result = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024 });
      assert.ifError(result.error);
      assert.equal(result.status, 2, result.stderr || result.stdout);
      return result.stdout;
    };
    const report = JSON.parse(run(['scan', root]));
    assert.deepEqual(report.semanticSkipped, [entry]);
    assert.deepEqual(report.operations, []);
    const checked = JSON.parse(run(['check', root, '--policy', policyPath, '--strict']));
    assert.equal(checked.check.outcome, 'inconclusive');
    assert.equal(checked.check.incomplete, true);

    const reportPath = join(root, 'report.json.txt');
    await writeFile(reportPath, JSON.stringify(report));
    const bom = JSON.parse(run(['cbom', reportPath]));
    assert.deepEqual(bom.components ?? [], []);
    assert.equal(bom.properties.find(item => item.name === 'cryptobridge:coverage').value, 'incomplete or unknown');
    assert.equal(JSON.stringify(bom).includes('bcryptjs'), false);

    const registered = exportRegisteredCbom(report);
    assert.equal(registered.status, 'available');
    assert.deepEqual(registered.cbom.components ?? [], []);
    const check = summarizePolicyCheck(report);
    assert.equal(check.status, 'available');
    assert.equal(check.coverage.analysisIncomplete, true);
    assert.equal(prepareMigrationReview(report).worklist.analysisIncomplete, true);

    const summary = summarizeRestrictedScan(await scanRestricted(await openScope(root)));
    assert.equal(summary.status, 'available');
    assert.equal(summary.coverage.semanticSkips, 1);
    assert.equal(summary.coverage.analysisIncomplete, true);
    assert.equal(JSON.stringify(summary).includes('bcryptjs'), false);
  });
});
