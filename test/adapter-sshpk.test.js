import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { writeFile } from 'node:fs/promises';
import { staticParameterEvidence } from '../packages/core/parameter-evidence.js';
import { evaluate } from '../packages/policy/index.js';
import { summarizePolicyCheck } from '../packages/agents/policy-check.js';
import { compareReports } from '../packages/reports/diff.js';
import { toCbom } from '../packages/reports/cbom.js';
import { toCbomXml } from '../packages/reports/cbom-xml.js';
import { exportRegisteredCbom } from '../packages/agents/cbom-export.js';
import { validateCbomResponse } from '../packages/agents/cbom-response.js';
import { createReportExecutor } from '../packages/agents/executor.js';
import { createReportProtocol } from '../packages/agents/protocol.js';
import { fileURLToPath } from 'node:url';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { summarizeRestrictedScan } from '../packages/agents/scan-summary.js';
import { project, both, installed } from './adapter-fixtures.js';

const manifest = { name: 'fixture', version: '1.0.0', private: true };
const lock = installed(['sshpk', '1.18.0']);
const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const load = "const s = require('sshpk');\n";
const pk = load + 'const k = s.parsePrivateKey(input);\n';
const cert = load + 'const c = s.parseCertificate(input);\n';
const brief = items => items.map(({ method, purpose, algorithm, parameters, line }) =>
  [method, purpose, algorithm, parameters ?? null, line]);
const op = (method, purpose, algorithm, line = 2, parameters = null) => [method, purpose, algorithm, parameters, line];

async function scanned(cases, callback, locked = lock) {
  await project({ 'app/package.json': manifest, ...(locked ? { 'app/package-lock.json': locked } : {}),
    ...Object.fromEntries(cases.map(([source], i) => ['app/f' + i + '.ts', source])) }, async workspace => {
    const root = join(workspace, 'app');
    const [report, mcp] = await both(root);
    for (const field of ['operations', 'auxiliaryOperations', 'semanticSkipped']) assert.deepEqual(mcp[field], report[field]);
    await callback(report, root, mcp, workspace);
  });
}

test('sshpk top-level imports, static class aliases, generation and reading', async () => {
  const cases = [
    ["import s from 'sshpk';\ns.generatePrivateKey('ed25519');", [op('generatePrivateKey', 'key-generation', 'Ed25519')]],
    ["import * as s from 'sshpk';\ns.generatePrivateKey('ecdsa');", [op('generatePrivateKey', 'key-generation', 'ECDSA', 2, { curve: 'nistp256' })]],
    ["import { generatePrivateKey as make } from 'sshpk';\nmake('ecdsa', {curve:'nistp384'});", [op('generatePrivateKey', 'key-generation', 'ECDSA', 2, { curve: 'nistp384' })]],
    ["const { PrivateKey: P } = require('sshpk');\nP.generate('ecdsa', options);", [op('PrivateKey.generate', 'key-generation', 'ECDSA')]],
    [load + "s.generatePrivateKey(kind);", [op('generatePrivateKey', 'key-generation', null)]],
    [load + "s.PrivateKey.generate('ecdsa', {...options});", [op('PrivateKey.generate', 'key-generation', 'ECDSA')]],
    [load + "s.PrivateKey.generate('ecdsa', {[field]: curve});", [op('PrivateKey.generate', 'key-generation', 'ECDSA')]],
    [load + 's.parseKey(input);', [op('parseKey', 'key-import', null)]],
    [load + 's.Key.parse(input);', [op('Key.parse', 'key-import', null)]],
    [load + 's.parsePrivateKey(input);', [op('parsePrivateKey', 'key-import', null)]],
    [load + 's.PrivateKey.parse(input);', [op('PrivateKey.parse', 'key-import', null)]],
    [load + 's.parseCertificate(input);', [], 'parseCertificate'],
    [load + 's.Certificate.parse(input);', [], 'Certificate.parse'],
    [load + 's.createCertificate(subject, key, issuer, issuerKey);', [op('createCertificate', 'signature', null)]],
    [load + 's.createSelfSignedCertificate(subject, key);', [op('createSelfSignedCertificate', 'signature', null)]],
    [load + 's.Certificate.create(subject, key, issuer, issuerKey);', [op('Certificate.create', 'signature', null)]],
    [load + 's.Certificate.createSelfSigned(subject, key);', [op('Certificate.createSelfSigned', 'signature', null)]]
  ];
  await scanned(cases, report => {
    assert.deepEqual(report.semanticSkipped, []);
    cases.forEach(([source, expected, auxiliary], i) => {
      const file = 'f' + i + '.ts';
      assert.deepEqual(brief(report.operations.filter(item => item.file === file)), expected, source);
      assert.deepEqual(report.auxiliaryOperations.filter(item => item.file === file).map(x => [x.method, x.category, x.line]),
        auxiliary ? [[auxiliary, 'certificate', 2]] : [], source);
      assert.ok(report.operations.filter(item => item.file === file).every(x => x.libraryVersion.version === '1.18.0'));
    });
  });
});

test('sshpk closed instance methods, signer chains and literal options', async () => {
  const cases = [
    [pk + "const signer = k.createSign('sha256');\nsigner.update(data);\nsigner.sign();", [op('parsePrivateKey','key-import',null),op('createSign','signature',null,3,{configuredHash:'SHA-256'})]],
    [pk + 'k.createSign().update(data).sign();', [op('parsePrivateKey','key-import',null),op('createSign','signature',null,3)]],
    [pk + 'const verifier = k.createVerify(hash);\nverifier.update(data); verifier.verify(signature);', [op('parsePrivateKey','key-import',null),op('createVerify','verification',null,3)]],
    [pk + "k.hash('sha512');\nk.fingerprint();", [op('parsePrivateKey','key-import',null),op('hash','hash','SHA-512',3),op('fingerprint','hash','SHA-256',4)]],
    [cert + "c.hash('md5');\nc.fingerprint(hash);\nc.signWith(key);\nc.isSignedByKey(key);\nc.isSignedBy(issuer);", [op('hash','hash','MD5',3),op('fingerprint','hash',null,4),op('signWith','signature',null,5),op('isSignedByKey','verification',null,6),op('isSignedBy','verification',null,7)]],
    [pk + 'const dh = k.createDH();\ndh.computeSecret(peer);', [op('parsePrivateKey','key-import',null),op('createDH','key-agreement',null,3),op('computeSecret','key-agreement',null,4)]],
    [pk + 'k.createDiffieHellman().computeSecret(peer);', [op('parsePrivateKey','key-import',null),op('createDiffieHellman','key-agreement',null,3),op('computeSecret','key-agreement',null,3)]],
    [pk + "k.toString('openssh', {passphrase});\nk.toBuffer('ssh-private', {passphrase});\nk.toString();\nk.toPublic().toBuffer();", [op('parsePrivateKey','key-import',null),op('toString','encryption',null,3),op('toBuffer','encryption',null,4)]],
    [pk + "k.toBuffer('ssh-private', {passphrase,cipher:'aes256-ctr'});", [op('parsePrivateKey','key-import',null),op('toBuffer','encryption',null,3)]],
    [pk + "k.toBuffer('pkcs8', {passphrase});", [op('parsePrivateKey','key-import',null)]],
    [load + "const k = s.generatePrivateKey('ecdsa');\nk.createDH().computeSecret(peer);", [op('generatePrivateKey','key-generation','ECDSA',2,{curve:'nistp256'}),op('createDH','key-agreement','ECDH',3),op('computeSecret','key-agreement','ECDH',3)]]
  ];
  await scanned(cases, report => {
    assert.deepEqual(report.semanticSkipped, []);
    cases.forEach(([source, expected], i) => assert.deepEqual(brief(report.operations.filter(item => item.file === 'f' + i + '.ts')), expected, source));
  });
});

test('sshpk uncertain origins, escaped and mutated receivers and unhandled methods warn without invention', () => {
  for (const tail of ['k.toString(format, opts);', "k.toBuffer('ssh-private', {passphrase,cipher});", "k.toBuffer('ssh-private', {...opts});", "k.toString('openssh', {[field]: passphrase});",
    'k.unknown();', 'k.createSign().unknown();', 'let alias = k; alias.hash(hash);', 'use(k);\nk.hash(hash);',
    'k.hash = other; k.hash(hash);', 'const signer = k.createSign(); use(signer); signer.sign();',
    'const dh = k.createDH(); dh.computeSecret = other; dh.computeSecret(peer);']) {
    const result = analyzeSource('a.ts', pk + tail);
    assert.deepEqual(result.unsupportedLibraries, ['sshpk'], tail);
    assert.deepEqual(result.operations.map(x => x.method), ['parsePrivateKey'], tail);
  }
  for (const source of ['function f(k) { k.createSign().sign(); k.hash(hash); }', 'const s = {}; s.generatePrivateKey(kind);',
    'function generatePrivateKey(kind) {} generatePrivateKey(kind);', 'function f(createSign) { createSign(hash); }',
    'function f(s) { s.parseKey(input); }']) {
    const result = analyzeSource('a.ts', source);
    assert.deepEqual(result.operations, [], source);
    assert.deepEqual(result.auxiliaryOperations, [], source);
  }
});

test('sshpk exact lockfile evidence, auxiliary separation and CLI/API/MCP parity', async () => {
  const cases = [[pk + "k.fingerprint();\ns.parseCertificate(certificate);"]];
  for (const version of [null, '1.17.0', '1.18.1']) {
    await scanned(cases, report => {
      assert.deepEqual(report.operations, []);
      assert.deepEqual(report.auxiliaryOperations, []);
      assert.equal(report.semanticSkipped[0].reason, version ? 'crypto-library-unsupported' : 'crypto-library-version-unverified');
    }, version ? installed(['sshpk', version]) : null);
  }
  await scanned(cases, async (report, root, mcp, workspace) => {
    assert.deepEqual(report.semanticSkipped, []);
    const run = spawnSync(process.execPath, [cli, 'scan', root], { encoding: 'utf8', timeout: 30000 });
    assert.equal(run.status, 0, run.stderr);
    const cliReport = JSON.parse(run.stdout);
    assert.deepEqual(brief(cliReport.operations), brief(report.operations));
    assert.deepEqual(cliReport.auxiliaryOperations, report.auxiliaryOperations);
    const summary = summarizeRestrictedScan(mcp);
    assert.equal(summary.status, 'available');
    assert.equal(summary.counts.staticOperations, 2);
    assert.equal(summary.counts.auxiliaryOperations, 1);
    const protocol = createReportProtocol(await createReportExecutor(workspace, { reports: [], projects: [{ id: 'app', path: 'app' }] }));
    await protocol({ jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    await protocol({ jsonrpc: '2.0', method: 'notifications/initialized' });
    const response = await protocol({ jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: { name: 'scan_project', arguments: { projectId: 'app' } } });
    assert.deepEqual(JSON.parse(response.result.content[0].text), summary);
  });
});

test('sshpk public entry points attribute all import forms without attributing shadowed names', async () => {
  const methods = ['generatePrivateKey', 'PrivateKey.generate', 'parseKey', 'Key.parse',
    'parsePrivateKey', 'PrivateKey.parse', 'parseCertificate', 'Certificate.parse',
    'createCertificate', 'createSelfSignedCertificate', 'Certificate.create', 'Certificate.createSelfSigned'];
  const cases = [];
  for (const method of methods) {
    const [head, tail] = method.split('.');
    const suffix = tail ? '.' + tail : '';
    for (const [declaration, call] of [
      ["import s from 'sshpk';", 's.' + method], ["import * as s from 'sshpk';", 's.' + method],
      ["import {" + head + " as f} from 'sshpk';", 'f' + suffix],
      ["const s = require('sshpk');", 's.' + method],
      ["const {" + head + ": f} = require('sshpk');", 'f' + suffix]
    ]) cases.push([declaration + '\n' + call + '(input);', method]);
    for (const source of ['function f(' + head + ') { ' + head + suffix + '(input); }',
      'const s = {}; s.' + method + '(input);']) assert.deepEqual(analyzeSource('a.ts', source).operations, [], source);
  }
  await scanned(cases, report => {
    assert.deepEqual(report.semanticSkipped, []);
    cases.forEach(([source, method], i) => {
      const rows = [...report.operations, ...report.auxiliaryOperations].filter(x => x.file === 'f' + i + '.ts');
      assert.deepEqual(rows.map(x => [x.method, x.line]), [[method, 2]], source);
    });
  });
});

test('sshpk known data fields are reads, never cryptographic operations', async () => {
  const cases = [
    [load + "const k=s.parseKey(input); if(k.type !== 'rsa') use(k.size,k.curve,k.comment,k.source);", 'parseKey'],
    [pk + 'const t=k.type; const n=k.size; const c=k.curve; const note=k.comment; const src=k.source;', 'parsePrivateKey'],
    [cert + 'const serial=c.serial; const from=c.validFrom; const until=c.validUntil; const purposes=c.purposes;', null],
    ...['k.type=other;', 'delete k.type;', 'k.size++;', 'k.unknown;', 'k[field];', "k['type'];", 'k.type();', 'new k.type();', 'k.type.value=other;', 'Object.assign(k,options);', 'const t=k.type; use(k);', 'const t=k.type; k.comment=other;'].map(tail => [pk+tail,'parsePrivateKey',true]),
    ...['c.subjectKey;', 'c.issuerKey;', 'c.validFrom.setTime(value);', 'c.serial[0]=value;', 'delete c.purposes;', 'c.unknown;'].map(tail => [cert+tail,null,true])
  ];
  await scanned(cases, report => {
    cases.forEach(([source, method, warns], i) => {
      const file = 'f' + i + '.ts';
      assert.equal(report.semanticSkipped.some(x => x.file === file), Boolean(warns), source);
      assert.deepEqual(report.operations.filter(x => x.file === file).map(x => x.method), method ? [method] : [], source);
      if (!method) assert.deepEqual(report.auxiliaryOperations.filter(x => x.file === file).map(x => x.method), ['parseCertificate'], source);
    });
  });
});

test('sshpk verified generation curve changes survive diff and JSON, XML and MCP CBOM', async () => {
  const curves = [['nistp256', 'secp256r1'], ['nistp384', 'secp384r1'], ['nistp521', 'secp521r1']];
  await scanned([[load + "s.generatePrivateKey('ecdsa');"]], async (first, root) => {
    let previous = { schemaVersion: '1.1', ...first };
    for (const [curve, canonical] of curves) {
      await writeFile(join(root, 'f0.ts'), load + "s.generatePrivateKey('ecdsa', {curve:'" + curve + "'});");
      const [report, restricted] = await both(root);
      const operation = report.operations[0];
      assert.deepEqual(operation.parameters, { curve });
      assert.deepEqual(staticParameterEvidence(operation), { curve });
      assert.deepEqual(restricted.operations, report.operations);
      const full = { schemaVersion: '1.1', ...report };
      const changes = compareReports(previous, full).operationChanges;
      if (curve === 'nistp256') assert.deepEqual(changes, []);
      else assert.deepEqual(changes.map(x => [x.parameters.curve, x.change]).sort(),
        [[previous.operations[0].parameters.curve, -1], [curve, 1]].sort());
      assert.equal(toCbom(full).components[0].cryptoProperties.algorithmProperties.curve, canonical);
      assert.match(toCbomXml(full), new RegExp('<curve>' + canonical + '</curve>'));
      const registered = exportRegisteredCbom({ schemaVersion: '1.1', ...restricted });
      assert.equal(registered.status, 'available');
      assert.equal(registered.cbom.components[0].cryptoProperties.algorithmProperties.curve, canonical);
      assert.equal(validateCbomResponse(registered).status, 'available');
      const forged = structuredClone(registered);
      forged.cbom.components[0].cryptoProperties.algorithmProperties.curve = 'unknown';
      assert.equal(validateCbomResponse(forged).status, 'unavailable');
      previous = full;
    }
    const operation = previous.operations[0];
    await writeFile(join(root, 'f0.ts'), load + "s.PrivateKey.generate('ecdsa', {curve:'nistp384'});");
    const [staticClass] = await both(root);
    assert.deepEqual(staticParameterEvidence(staticClass.operations[0]), { curve: 'nistp384' });
    for (const invalid of [
      { ...operation, library: 'other' }, { ...operation, method: 'hash' },
      { ...operation, purpose: 'signature' }, { ...operation, algorithm: 'RSA' },
      { ...operation, algorithmRole: 'allowlist' }, { ...operation, libraryVersion: { status: 'unverified' } },
      { ...operation, libraryVersion: { status: 'verified', version: '1.18.1' } },
      { ...operation, parameters: { curve: 'unproved' } }
    ]) {
      assert.equal(staticParameterEvidence(invalid)?.curve, undefined);
      assert.equal(toCbom({ schemaVersion: '1.1', operations: [invalid] }).components[0].cryptoProperties.algorithmProperties?.curve, undefined);
    }
  });
});

test('sshpk configured signing and verification hashes reach policy, diff and CBOM without guessing', async () => {
  const source = hash => load + "const k=s.generatePrivateKey('ecdsa'); k.createSign('" + hash +
    "').sign(); k.createVerify('" + hash + "').verify(signature);";
  await scanned([[source('sha1')]], async (first, root) => {
    const before = { schemaVersion: '1.1', ...first };
    const sign = before.operations.find(x => x.method === 'createSign');
    const verify = before.operations.find(x => x.method === 'createVerify');
    assert.deepEqual(staticParameterEvidence(sign), { configuredHash: 'SHA-1' });
    assert.deepEqual(staticParameterEvidence(verify), { configuredHash: 'SHA-1' });
    const assessed = evaluate(before.operations);
    assert.equal(assessed.find(x => x.method === 'createSign').status, 'blocked');
    assert.equal(assessed.find(x => x.method === 'createVerify').configuredHashAssessment.algorithm, 'SHA-1');
    assert.equal(summarizePolicyCheck(before).outcome, 'blocked');
    await writeFile(join(root, 'f0.ts'), source('sha256'));
    const [report, restricted] = await both(root);
    const after = { schemaVersion: '1.1', ...report };
    const changes = compareReports(before, after).operationChanges;
    assert.equal(changes.length, 4);
    for (const method of ['createSign', 'createVerify']) assert.deepEqual(changes.filter(x => x.method === method)
      .map(x => [x.parameters.configuredHash, x.change]).sort(), [['SHA-1', -1], ['SHA-256', 1]]);
    const digest = component => component.properties.find(x => x.name === 'cryptobridge:configured-hash')?.value;
    assert.deepEqual(toCbom(after).components.map(digest).filter(Boolean), ['SHA-256', 'SHA-256']);
    const registered = exportRegisteredCbom({ schemaVersion: '1.1', ...restricted });
    assert.equal(registered.status, 'available');
    assert.deepEqual(registered.cbom.components.map(digest).filter(Boolean), ['SHA-256', 'SHA-256']);
    assert.equal(validateCbomResponse(registered).status, 'available');
    for (const invalid of [
      { ...sign, library: 'other' }, { ...sign, method: 'hash' }, { ...sign, purpose: 'verification' },
      { ...sign, algorithm: 'RSA' }, { ...sign, algorithmRole: 'allowlist' },
      { ...sign, libraryVersion: { status: 'unverified' } },
      { ...sign, libraryVersion: { status: 'verified', version: '1.18.1' } },
      { ...sign, parameters: { configuredHash: 'unproved' } }
    ]) assert.equal(staticParameterEvidence(invalid)?.configuredHash, undefined);
    await writeFile(join(root, 'f0.ts'), pk + "k.createSign('sha256').sign(); k.createVerify().verify(signature);");
    const [unknown] = await both(root);
    const unknownSign = unknown.operations.find(x => x.method === 'createSign');
    assert.equal(unknownSign.algorithm, null);
    assert.deepEqual(staticParameterEvidence(unknownSign), { configuredHash: 'SHA-256' });
    assert.equal(staticParameterEvidence(unknown.operations.find(x => x.method === 'createVerify')), undefined);
    await writeFile(join(root, 'f0.ts'), load + "const k=s.generatePrivateKey('ed25519'); k.createSign('sha512').sign();");
    const [ed, restrictedEd] = await both(root);
    const edSign = ed.operations.find(x => x.method === 'createSign');
    assert.equal(edSign.algorithm, 'Ed25519');
    assert.deepEqual(staticParameterEvidence(edSign), { configuredHash: 'SHA-512' });
    const exportedEd = exportRegisteredCbom({ schemaVersion: '1.1', ...restrictedEd });
    assert.equal(exportedEd.status, 'available');
    assert.ok(exportedEd.cbom.components.some(x => digest(x) === 'SHA-512'));
  });
});
