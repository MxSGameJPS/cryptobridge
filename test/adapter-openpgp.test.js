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

test('openpgp accepts only direct, closed options of its own functions for known instances', async () => {
  const workflow = 'const key = await pgp.readKey({armoredKey}); const message = await pgp.createMessage({text}); ';
  const cases = [
    [prep + workflow + 'await pgp.encrypt({message,encryptionKeys:key});', ['readKey','encrypt']],
    [prep + 'await pgp.encrypt({message:await pgp.createMessage({text}),encryptionKeys:[await pgp.readKey({armoredKey}),await pgp.readKey({armoredKey})]});', ['encrypt','readKey','readKey']],
    [prep + 'const a=await pgp.readPrivateKey({armoredKey}); const b=await pgp.readPrivateKey({armoredKey}); await pgp.sign({message,signingKeys:[a,b]});', ['readPrivateKey','readPrivateKey','sign']],
    [prep + 'const key=await pgp.readPrivateKey({armoredKey}); await pgp.decryptKey({privateKey:key,passphrase});', ['readPrivateKey','decryptKey']],
    [prep + 'const key=await pgp.readPrivateKey({armoredKey}); await pgp.encryptKey({privateKey:key,passphrase});', ['readPrivateKey','encryptKey']],
    [prep + 'const key=await pgp.readPrivateKey({armoredKey}); await pgp.reformatKey({privateKey:key}); await pgp.revokeKey({key});', ['readPrivateKey','reformatKey','revokeKey']],
    [prep + 'const key=await pgp.readKey({armoredKey}); await pgp.generateSessionKey({encryptionKeys:key}); await pgp.encryptSessionKey({encryptionKeys:key,data,algorithm});', ['readKey','generateSessionKey','encryptSessionKey']],
    [prep + 'const key=await pgp.readPrivateKey({armoredKey}); const message=await pgp.readMessage({armoredMessage}); await pgp.decryptSessionKeys({message,decryptionKeys:key});', ['readPrivateKey','decryptSessionKeys']],
    [prep + 'const key=await pgp.readKey({armoredKey}); const signature=await pgp.readSignature({armoredSignature}); await pgp.verify({message,verificationKeys:key,signature});', ['readKey','verify']],
    [prep + 'const signature=await pgp.readSignature({armoredSignature}); await pgp.encrypt({message,signature}); await pgp.decrypt({message,signature});', ['encrypt','decrypt']],
    [prep + 'const key=await pgp.readKey({armoredKey}); const alias=key; await pgp.encrypt({message,encryptionKeys:alias});', ['readKey','encrypt']],
    ["import {readKey as read, encrypt as enc, createMessage as create} from 'openpgp'; const key=await read({armoredKey}); await enc({message:await create({text}),encryptionKeys:key});", ['readKey','encrypt']],
    ["const {readKey:read, encrypt:enc}=require('openpgp'); const key=await read({armoredKey}); await enc({message,encryptionKeys:key});", ['readKey','encrypt']],
    [prep + 'const key=await pgp.readKey({armoredKey}); const message=await pgp.createMessage({text}); await pgp.decrypt({message,verificationKeys:key});', ['readKey','decrypt','decrypt']],
    ...[
      'function local(o){} local({message,encryptionKeys:key});',
      'function f(pgp){pgp.encrypt({message,encryptionKeys:key});} f(other);',
      'other.encrypt({message,encryptionKeys:key});',
      'pgp.sign({message,encryptionKeys:key});',
      'pgp.encrypt({message,...options,encryptionKeys:key});',
      'pgp.encrypt({message,encryptionKeys:[key,...other]});',
      'pgp.encrypt({message,[field]:key});',
      'pgp.encrypt({message,encryptionKeys:key,encryptionKeys:other});',
      'const saved={message,key}; pgp.encrypt(saved);',
      'let copy=key; pgp.encrypt({message,encryptionKeys:copy});',
      'pgp.encrypt({message,encryptionKeys:[...key]});',
      'pgp.encrypt?.({message,encryptionKeys:key});',
      'pgp.encrypt({message,encryptionKeys:key},other);',
      'pgp.encrypt({message}); pgp.unknown({encryptionKeys:key});',
      'pgp.encrypt({message,encryptionKeys:key}); key=other;',
      'export {key}; pgp.encrypt({message});',
      'function f(){return key;} pgp.encrypt({message});',
      'pgp.encrypt({message,encryptionKeys:key}); use(key);',
      'pgp.encrypt({message,encryptionKeys:key}); key.verifyPrimaryKey();',
      'pgp.encrypt=other; pgp.encrypt({message,encryptionKeys:key});'
    ].map(tail => [prep + workflow + tail, null])
  ];
  for (const version of versions) await scanned(cases, version, api => {
    cases.forEach(([source, expected], i) => {
      const file = 'f' + i + '.ts';
      const actual = api.operations.filter(x => x.file === file).map(x => x.method);
      assert.equal(api.semanticSkipped.some(x => x.file === file), !expected, source);
      if (expected) assert.deepEqual(actual.sort(), [...expected].sort(), source);
    });
  });
});

test('openpgp cleartext helpers format without signing or verifying', async () => {
  const cases = [
    [prep + 'await pgp.createCleartextMessage({text});'],
    [prep + 'await pgp.readCleartextMessage({cleartextMessage});'],
    [prep + 'const message=await pgp.createCleartextMessage({text}); await pgp.sign({message,signingKeys});', 'sign'],
    [prep + 'await pgp.verify({message:await pgp.readCleartextMessage({cleartextMessage}),verificationKeys});', 'verify'],
    [prep + 'const message=await pgp.createCleartextMessage({text}); message.sign();', null, true],
    [prep + 'const message=await pgp.readCleartextMessage({cleartextMessage}); use(message);', null, true]
  ];
  for (const version of versions) await scanned(cases, version, api => {
    cases.forEach(([source, method, warns], i) => {
      const file = 'f' + i + '.ts';
      assert.equal(api.semanticSkipped.some(x => x.file === file), Boolean(warns), source);
      assert.deepEqual(api.operations.filter(x => x.file === file).map(x => x.method), method ? [method] : [], source);
      assert.deepEqual(api.auxiliaryOperations.filter(x => x.file === file), [], source);
    });
  });
});

test('openpgp formatting-only default import has the same exact-version boundary as cryptographic calls', async () => {
  const cases = [["import pgp from 'openpgp'; await pgp.createCleartextMessage({text});"],
    ["import pgp from 'openpgp'; await pgp.readCleartextMessage({cleartextMessage});"],
    ["import pgp from 'openpgp'; const message=await pgp.createCleartextMessage({text}); await pgp.sign({message,signingKeys});"]];
  for (const version of versions) await scanned(cases, version, api => {
    assert.deepEqual(api.auxiliaryOperations, []);
    assert.equal(api.semanticSkipped.length, version === '5.11.3' ? 0 : cases.length);
    assert.deepEqual(api.operations.map(x => x.method), version === '5.11.3' ? ['sign'] : []);
  });
});
