// SPDX-FileCopyrightText: 2026 Saulo Pavanello
// SPDX-License-Identifier: Apache-2.0

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createReportExecutor } from '../packages/agents/executor.js';
import { createReportProtocol } from '../packages/agents/protocol.js';
import { exportRegisteredCbom } from '../packages/agents/cbom-export.js';
import { validateCbomResponse } from '../packages/agents/cbom-response.js';
import { validateScanSummary } from '../packages/agents/scan-summary.js';
import { inventory } from '../packages/inventory/index.js';
import { project, installed } from './adapter-fixtures.js';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const manifest = { name: 'fixture', version: '1.0.0', private: true, dependencies: { 'nostr-tools': '^2.27.0' } };
const source = `const n = require('nostr-tools');
const { encrypt } = require('nostr-tools/nip44');
n.generateSecretKey();
n.finalizeEvent(e, k);
n.verifyEvent(e);
n.getEventHash(e);
n.nip04.encrypt(k, p, t);
encrypt(t, key);
n.nip59.wrapEvent(e, k, p);
`;
const files = { 'app/package.json': manifest, 'app/package-lock.json': installed(['nostr-tools', '2.27.0']),
  'app/index.js': source, 'policy.json': { version: 'nostr-1', statuses: {} } };
const site = 'cryptobridge:static-call-sites';
const property = (bom, name) => bom.properties.find(item => item.name === name)?.value;

function run(args, status) {
  const result = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 30000, maxBuffer: 4 * 1024 * 1024 });
  assert.ifError(result.error);
  assert.equal(result.status, status, result.stderr || result.stdout);
  return result.stdout;
}

test('nostr operations flow through CLI, CBOM, diff, plan and inventory', async () => {
  await project(files, async root => {
    const app = join(root, 'app');
    const report = JSON.parse(run(['scan', app], 0));
    assert.equal(report.operations.length, 15);
    assert.equal(report.callSites, 7);
    assert.equal(report.policyVersion, '0.6.4');
    assert.deepEqual(report.semanticSkipped, []);
    assert.deepEqual((await inventory(app)).dependencies.map(item => item.name), ['nostr-tools']);
    const checked = JSON.parse(run(['check', app, '--policy', join(root, 'policy.json'), '--investigative'], 0));
    assert.equal(checked.callSites, 7);
    assert.equal(checked.check.unresolvedOperations, 0);
    assert.equal(JSON.parse(run(['plan', app], 0)).callSites, 7);

    const path = join(root, 'report.json.txt');
    await writeFile(path, JSON.stringify(report));
    const bom = JSON.parse(run(['cbom', path], 0));
    assert.equal(property(bom, site), '7');
    assert.equal(property(bom, 'cryptobridge:unresolved-operations'), '0');
    const described = new Set(bom.components.map(component => [component.name,
      component.cryptoProperties.algorithmProperties?.primitive,
      component.cryptoProperties.algorithmProperties?.curve].join(' ')));
    for (const row of ['Schnorr signature secp256k1', 'ECDH key-agree secp256k1', 'secp256k1  secp256k1',
      'HKDF kdf ', 'ChaCha20 stream-cipher ', 'HMAC mac ', 'AES-CBC block-cipher ', 'SHA-256 hash ']) {
      assert.equal(described.has(row), true, row);
    }
    const xml = run(['cbom', path, '--xml'], 0);
    assert.match(xml, /<curve>secp256k1<\/curve>/);
    assert.match(xml, /static-call-sites">7</);
    assert.deepEqual(JSON.parse(run(['diff', path, path], 0)).operationChanges, []);
  });
});

function forge(registered, match, change) {
  const copy = structuredClone(registered);
  change(copy.cbom.components.find(match));
  return validateCbomResponse(copy).status;
}
const set = (component, name, value) => { component.properties.find(item => item.name === 'cryptobridge:' + name).value = value; };
const named = (name, purpose) => component => component.name === name &&
  component.properties.some(item => item.value === purpose);

// EN: The MCP export answers only within its size limit, so the families are split into small projects.
// ES: La exportación MCP solo responde dentro de su límite de tamaño; las familias se dividen en proyectos pequeños.
// PT: A exportação MCP só responde dentro do limite de tamanho; as famílias são divididas em projetos pequenos.
const small = code => ({ ...files, 'app/index.js': "const n = require('nostr-tools');\n" + code });
const curve = value => item => { item.cryptoProperties.algorithmProperties.curve = value; };
const hash = value => item => set(item, 'configured-hash', value);
const purpose = value => item => set(item, 'purpose', value);

async function rejects(code, sites, forgeries) {
  await project(small(code), async root => {
    const registered = exportRegisteredCbom(JSON.parse(run(['scan', join(root, 'app')], 0)));
    assert.equal(registered.status, 'available', code);
    assert.equal(property(registered.cbom, site), sites, code);
    assert.equal(validateCbomResponse(structuredClone(registered)).status, 'available', code);
    for (const [match, change] of forgeries) assert.equal(forge(registered, match, change), 'unavailable', code);
  });
}

test('the MCP export rebuilds nostr components and rejects forged hash, curve and purpose', async () => {
  await rejects('n.finalizeEvent(e, k); n.verifyEvent(e); n.generateSecretKey();', undefined, [
    [named('Schnorr', 'signature'), hash('SHA-512')], [named('Schnorr', 'signature'), curve('secp256r1')],
    [named('Schnorr', 'signature'), purpose('verification')], [named('Schnorr', 'verification'), hash('SHA-1')],
    [named('Schnorr', 'verification'), curve('secp256r1')], [named('Schnorr', 'verification'), purpose('signature')]
  ]);
  await rejects('n.nip04.encrypt(k, p, t);', '1', [
    [named('ECDH', 'key-agreement'), curve('secp256r1')], [named('ECDH', 'key-agreement'), purpose('signature')]
  ]);
  await rejects('n.nip44.encrypt(t, key);', '1', [
    [named('HKDF', 'key-derivation'), hash('SHA-1')], [named('HMAC', 'mac'), hash('SHA-1')],
    [named('HKDF', 'key-derivation'), purpose('mac')]
  ]);
});

test('the MCP scan summary counts nostr call sites', async () => {
  await project(files, async root => {
    const executor = await createReportExecutor(root, { reports: [], projects: [{ id: 'app', path: 'app' }] });
    const protocol = createReportProtocol(executor);
    await protocol({ jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    await protocol({ jsonrpc: '2.0', method: 'notifications/initialized' });
    const response = await protocol({ jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: { name: 'scan_project', arguments: { projectId: 'app' } } });
    const summary = JSON.parse(response.result.content[0].text);
    assert.equal(summary.status, 'available');
    assert.equal(summary.counts.staticOperations, 15);
    assert.equal(summary.counts.callSites, 7);
    assert.equal(summary.counts.unresolvedOperations, 0);
    assert.equal(validateScanSummary(summary).status, 'available');
  });
});
