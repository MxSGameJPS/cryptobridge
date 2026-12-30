import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { createReportExecutor } from '../packages/agents/executor.js';
import { createReportProtocol } from '../packages/agents/protocol.js';
import { fileURLToPath } from 'node:url';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { summarizeRestrictedScan } from '../packages/agents/scan-summary.js';
import { project, both, installed } from './adapter-fixtures.js';

const manifest = { name: 'fixture', version: '1.0.0', private: true };
const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const versions = ['5.11.3', '6.4.0'];
const methods = {
  generateKey: 'key-generation', readKey: 'key-import', readKeys: 'key-import',
  readPrivateKey: 'key-import', readPrivateKeys: 'key-import',
  encryptKey: 'encryption', decryptKey: 'decryption', encrypt: 'encryption', decrypt: 'decryption',
  sign: 'signature', verify: 'verification', generateSessionKey: 'key-generation',
  encryptSessionKey: 'key-management', decryptSessionKeys: 'key-management',
  reformatKey: 'key-management', revokeKey: 'key-management'
};
const prep = "import * as pgp from 'openpgp';\n";
const op = (method, purpose, algorithm = null, parameters = null) => [method, purpose, algorithm, parameters];
const brief = items => items.map(x => op(x.method, x.purpose, x.algorithm, x.parameters ?? null));

async function scanned(cases, version, callback) {
  const files = Object.fromEntries(cases.map(([source], i) => ['app/f' + i + '.ts', source]));
  await project({ 'app/package.json': manifest, ...(version ? { 'app/package-lock.json': installed(['openpgp', version]) } : {}), ...files }, async workspace => {
    const root = join(workspace, 'app');
    const [api, restricted] = await both(root);
    for (const name of ['operations', 'auxiliaryOperations', 'semanticSkipped']) assert.deepEqual(restricted[name], api[name]);
    await callback(api, root, restricted, workspace);
  });
}

test('openpgp each supported top-level function, exact versions, import forms and shadowed names', async () => {
  for (const version of versions) {
    const cases = [];
    for (const [name, purpose] of Object.entries(methods)) {
      const args = name === 'encrypt' || name === 'decrypt' ? '{message}' : 'options';
      for (const source of [
        prep + 'pgp.' + name + '(' + args + ');',
        "import { " + name + " as f } from 'openpgp';\nf(" + args + ");",
        "const pgp = require('openpgp');\npgp." + name + '(' + args + ');',
        "const { " + name + ": f } = require('openpgp');\nf(" + args + ");",
        ...(version === '5.11.3' ? ["import pgp from 'openpgp';\npgp." + name + '(' + args + ');'] : [])
      ]) cases.push([source, op(name, purpose)]);
      for (const source of [
        'function ' + name + '(options) {} ' + name + '(options);',
        'function f(' + name + ') { ' + name + '(options); }',
        'const pgp = {}; pgp.' + name + '(options);'
      ]) assert.deepEqual(analyzeSource('a.ts', source).operations, [], source);
    }
    await scanned(cases, version, api => {
      assert.deepEqual(api.semanticSkipped, []);
      assert.deepEqual(api.auxiliaryOperations, []);
      cases.forEach(([source, expected], i) => {
        const rows = api.operations.filter(x => x.file === 'f' + i + '.ts');
        assert.deepEqual(brief(rows), [expected], source);
        assert.equal(rows[0].line, 2, source);
        assert.equal(rows[0].libraryVersion.version, version);
      });
    });
  }
});

test('openpgp RSA evidence is literal and defaults require closed options and unchanged configuration', async () => {
  const cases = [
    [prep + "pgp.generateKey({type:'rsa'});", op('generateKey','key-generation','RSA',{modulusLength:4096})],
    [prep + "pgp.generateKey({type:'rsa',rsaBits:3072});", op('generateKey','key-generation','RSA',{modulusLength:3072})],
    [prep + "pgp.generateKey({type:'rsa',rsaBits:bits});", op('generateKey','key-generation','RSA')],
    [prep + "pgp.generateKey({type:'rsa',config});", op('generateKey','key-generation','RSA')],
    [prep + "pgp.generateKey({type:'rsa',config,rsaBits:2048});", op('generateKey','key-generation','RSA',{modulusLength:2048})],
    [prep + "pgp.config.v6Keys = enabled;\npgp.generateKey({type:'rsa'});", op('generateKey','key-generation','RSA')],
    ["import {config as c,generateKey as g} from 'openpgp';\nc.minRSABits = size;\ng({type:'rsa'});", op('generateKey','key-generation','RSA')],
    [prep + 'pgp.generateKey(options);', op('generateKey','key-generation')],
    [prep + "pgp.generateKey({type:'rsa',...options});", op('generateKey','key-generation')],
    [prep + "pgp.generateKey({type:'rsa',[field]:value});", op('generateKey','key-generation')],
    [prep + "pgp.generateKey({curve:'p256'});", op('generateKey','key-generation')],
    [prep + "pgp.generateKey({type:'ecc',curve:'p256'});", op('generateKey','key-generation')]
  ];
  for (const version of versions) await scanned(cases, version, api => {
    assert.deepEqual(api.semanticSkipped, []);
    cases.forEach(([source, expected], i) => assert.deepEqual(brief(api.operations.filter(x => x.file === 'f' + i + '.ts')), [expected], source));
  });
});

test('openpgp conditional signing and verification use parts without invented algorithms', async () => {
  const cases = [
    [prep + 'pgp.encrypt({message, signingKeys});', ['encryption','signature']],
    [prep + 'pgp.decrypt({message, verificationKeys});', ['decryption','verification']],
    [prep + 'pgp.encrypt({message, signingKeys:[]});', ['encryption']],
    [prep + 'pgp.decrypt({message, verificationKeys:[]});', ['decryption']]
  ];
  for (const version of versions) await scanned(cases, version, api => {
    assert.deepEqual(api.semanticSkipped, []);
    cases.forEach(([source, expected], i) => {
      const rows = api.operations.filter(x => x.file === 'f' + i + '.ts');
      assert.deepEqual(rows.map(x => x.purpose), expected, source);
      assert.ok(rows.every(x => x.algorithm === null), source);
      if (expected.length === 2) {
        assert.deepEqual(rows.map(x => x.part), [{index:1,total:2},{index:2,total:2}]);
        assert.equal(rows[1].conditional, true);
      }
    });
  });
});

test('openpgp unsupported object methods and uncertain references warn; encoding and reading messages are not operations', () => {
  for (const tail of ['const m = await pgp.createMessage({text}); m.encrypt();',
    'const m = await pgp.readMessage({armoredMessage}); m.sign();',
    'const k = await pgp.readKey({armoredKey}); k.verifyPrimaryKey();',
    'const k = await pgp.readPrivateKey({armoredKey}); k.subkeys[0].revoke();',
    'const k = await pgp.readKey({armoredKey}); k.verifyPrimaryKey=other; k.verifyPrimaryKey();',
    'let k = await pgp.readKey({armoredKey}); k=other; k.verifyPrimaryKey();',
    'const k = await pgp.readKey({armoredKey}); use(k);',
    'pgp.encrypt(options);','pgp.decrypt({...options});','pgp.encrypt({[field]: value});','pgp.unknown(options);']) {
    const result = analyzeSource('a.ts', prep + tail);
    assert.deepEqual(result.unsupportedLibraries, ['openpgp'], tail);
    assert.ok(result.operations.every(x => ['readKey','readPrivateKey'].includes(x.method)), tail);
  }
  for (const name of ['createMessage','readMessage','readSignature','armor','unarmor']) {
    const result = analyzeSource('a.ts', prep + 'pgp.' + name + '(options);');
    assert.deepEqual(result.operations, [], name);
    assert.deepEqual(result.auxiliaryOperations, [], name);
    assert.equal(result.unsupportedLibraries, undefined, name);
  }
  const replaced = analyzeSource('a.ts', prep + 'pgp.encrypt = other; pgp.encrypt({message});');
  assert.deepEqual(replaced.operations, []);
  assert.deepEqual(replaced.unsupportedLibraries, ['openpgp']);
});

test('openpgp exact version gate, default import boundary and CLI/API/MCP parity', async () => {
  const cases = [[prep + "pgp.generateKey({type:'rsa'});\npgp.encrypt({message,signingKeys});"]];
  for (const version of [null, '5.11.4', '6.0.0', '6.4.1']) await scanned(cases, version, api => {
    assert.deepEqual(api.operations, []);
    assert.equal(api.semanticSkipped[0].reason, version ? 'crypto-library-unsupported' : 'crypto-library-version-unverified');
  });
  await scanned([["import pgp from 'openpgp';\npgp.sign({message, signingKeys});"]], '6.4.0', api => {
    assert.deepEqual(api.operations, []);
    assert.ok(api.semanticSkipped.length);
  });
  await scanned(cases, '6.4.0', async (api, root, restricted, workspace) => {
    assert.deepEqual(api.semanticSkipped, []);
    const run = spawnSync(process.execPath, [cli, 'scan', root], { encoding: 'utf8', timeout: 30000 });
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(brief(JSON.parse(run.stdout).operations), brief(api.operations));
    const summary = summarizeRestrictedScan(restricted);
    assert.equal(summary.status, 'available');
    assert.equal(summary.counts.staticOperations, 3);
    assert.equal(summary.counts.callSites, 2);
    const protocol = createReportProtocol(await createReportExecutor(workspace, { reports: [], projects: [{ id: 'app', path: 'app' }] }));
    await protocol({ jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    await protocol({ jsonrpc: '2.0', method: 'notifications/initialized' });
    const response = await protocol({ jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: { name: 'scan_project', arguments: { projectId: 'app' } } });
    assert.deepEqual(JSON.parse(response.result.content[0].text), summary);
  });
});
