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
import { summarizePolicyCheck } from '../packages/agents/policy-check.js';
import { policy } from '../packages/policy/index.js';
import { toCbom } from '../packages/reports/cbom.js';
import { compareReports } from '../packages/reports/diff.js';
import { project, installed } from './adapter-fixtures.js';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const manifest = { name: 'fixture', version: '1.0.0', private: true };
const lock = installed(['notp', '2.0.3'], ['password-hash', '1.2.2'], ['radius', '1.1.4'], ['web-push', '3.6.7']);
const files = source => ({ 'app/package.json': manifest, 'app/package-lock.json': lock, 'app/index.js': source,
  'policy.json': { version: 'composite-1', statuses: {} } });
const site = 'cryptobridge:static-call-sites';
const property = (bom, name) => bom.properties.find(item => item.name === name)?.value;

function run(args, status) {
  const result = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 30000, maxBuffer: 4 * 1024 * 1024 });
  assert.ifError(result.error);
  assert.equal(result.status, status, result.stderr || result.stdout);
  return result.stdout;
}

const push = `const w = require('web-push');
w.getVapidHeaders(a, b, c, d);
w.encrypt(a, b, c);
w.sendNotification(a, b);
`;

test('composite calls flow through CLI, CBOM, diff and plan', async () => {
  await project(files(push + "const r = require('radius');\nr.encode_response(p);\nr.encode(p);\n"), async root => {
    const app = join(root, 'app');
    const custom = join(root, 'policy.json');
    const report = JSON.parse(run(['scan', app], 0));
    assert.equal(report.operations.length, 12);
    assert.equal(report.callSites, 5);
    assert.equal(report.policyVersion, '0.6.3');
    const conditional = report.operations.filter(item => item.conditional);
    assert.equal(conditional.length, 7);
    for (const item of conditional) assert.equal(item.algorithm, null);
    const checked = JSON.parse(run(['check', app, '--policy', custom, '--investigative'], 0));
    assert.equal(checked.callSites, 5);
    assert.equal(checked.check.unresolvedOperations, 7);
    const strict = JSON.parse(run(['check', app, '--policy', custom], 2));
    assert.equal(strict.check.outcome, 'inconclusive');
    assert.equal(strict.check.incomplete, false);
    assert.equal(JSON.parse(run(['plan', app], 0)).callSites, 5);

    const path = join(root, 'report.json.txt');
    await writeFile(path, JSON.stringify(report));
    const bom = JSON.parse(run(['cbom', path], 2));
    assert.equal(property(bom, site), '5');
    assert.equal(property(bom, 'cryptobridge:unresolved-operations'), '7');
    const described = bom.components.map(component => [component.name,
      component.cryptoProperties.algorithmProperties?.primitive,
      component.cryptoProperties.algorithmProperties?.curve,
      component.properties.find(item => item.name === 'cryptobridge:occurrence-count').value]).sort();
    assert.deepEqual(described, [['AES-GCM', 'ae', undefined, '1'], ['ECDH', 'key-agree', 'secp256r1', '1'],
      ['ECDSA', 'signature', 'secp256r1', '1'], ['HKDF', 'kdf', undefined, '1'], ['MD5', 'hash', undefined, '1']]);
    const xml = run(['cbom', path, '--xml'], 2);
    assert.match(xml, /<curve>secp256r1<\/curve>/);
    assert.match(xml, /static-call-sites">5</);
    assert.equal(toCbom(report).components.some(item => item.name === 'HMAC'), false);
    assert.deepEqual(JSON.parse(run(['diff', path, path], 0)).operationChanges, []);
    const fewer = { ...report, operations: report.operations.slice(1) };
    const [change] = compareReports(report, fewer).operationChanges;
    assert.deepEqual([change.algorithm, change.parameters],
      ['ECDSA', { curve: 'P-256', configuredHash: 'SHA-256' }]);
    assert.equal(summarizePolicyCheck(report).counts.unresolved, 7);
  });
});

test('HMAC with SHA-1 or MD5 is not blocked and new families are review', async () => {
  await project(files(`const h = require('password-hash');
h.generate(a);
h.generate(a, { algorithm: 'md5' });
require('notp').totp.verify(t, k);
`), async root => {
    const report = JSON.parse(run(['scan', join(root, 'app')], 0));
    assert.deepEqual(report.operations.map(item => [item.algorithm, item.status, item.configuredHashAssessment?.algorithm]),
      [['HMAC', 'verify-context', 'SHA-1'], ['HMAC', 'verify-context', 'MD5'], ['HMAC', 'verify-context', 'SHA-1']]);
    assert.equal(report.operations.some(item => Object.hasOwn(item, 'part')), false);
    assert.equal(property(toCbom(report), site), undefined);
    for (const name of ['ECDSA', 'ECDH', 'Schnorr']) {
      assert.deepEqual([policy.statuses[name], policy.risks[name]], ['review', 'context-dependent'], name);
    }
  });
});

function forge(registered, algorithm, change) {
  const copy = structuredClone(registered);
  change(copy.cbom.components.find(item => item.name === algorithm), copy.cbom);
  return validateCbomResponse(copy).status;
}
const set = (component, name, value) => { component.properties.find(item => item.name === 'cryptobridge:' + name).value = value; };

test('the MCP export rebuilds the new components and rejects forged ones', async () => {
  await project(files(push), async root => {
    const report = JSON.parse(run(['scan', join(root, 'app')], 0));
    const registered = exportRegisteredCbom(report);
    assert.equal(registered.status, 'available');
    assert.equal(property(registered.cbom, site), '3');
    assert.equal(validateCbomResponse(structuredClone(registered)).status, 'available');
    for (const [algorithm, change] of [
      ['ECDSA', item => set(item, 'configured-hash', 'SHA-512')],
      ['ECDSA', item => { item.cryptoProperties.algorithmProperties.curve = 'secp256k1'; }],
      ['ECDSA', item => set(item, 'purpose', 'verification')],
      ['ECDH', item => { item.cryptoProperties.algorithmProperties.curve = 'secp384r1'; }],
      ['ECDH', item => set(item, 'purpose', 'signature')],
      ['HKDF', item => set(item, 'configured-hash', 'SHA-1')]
    ]) assert.equal(forge(registered, algorithm, change), 'unavailable', algorithm);
    for (const value of ['0', '9', '2.5', 'many']) {
      assert.equal(forge(registered, 'ECDSA', (item, bom) => {
        bom.properties.find(entry => entry.name === site).value = value;
      }), 'unavailable', value);
    }
  });
  await project(files(`require('notp').hotp.gen(k);
require('password-hash').generate(a, { algorithm: 'sha256' });
require('password-hash').verify(a, b);
`), async root => {
    const report = JSON.parse(run(['scan', join(root, 'app')], 0));
    const registered = exportRegisteredCbom(report);
    assert.equal(registered.cbom.components.length, 3);
    assert.equal(property(registered.cbom, site), undefined);
    assert.equal(validateCbomResponse(structuredClone(registered)).status, 'available');
    for (const [from, to] of [['SHA-1', 'SHA-512'], ['SHA-256', 'SHA-1'], ['password-hashing', 'mac']]) {
      const copy = structuredClone(registered);
      copy.cbom.components.flatMap(item => item.properties).find(item => item.value === from).value = to;
      assert.equal(validateCbomResponse(copy).status, 'unavailable', from);
    }
  });
});

test('the MCP scan summary counts call sites', async () => {
  await project(files(push), async root => {
    const executor = await createReportExecutor(root, { reports: [], projects: [{ id: 'app', path: 'app' }] });
    const protocol = createReportProtocol(executor);
    await protocol({ jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    await protocol({ jsonrpc: '2.0', method: 'notifications/initialized' });
    const response = await protocol({ jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: { name: 'scan_project', arguments: { projectId: 'app' } } });
    const summary = JSON.parse(response.result.content[0].text);
    assert.equal(summary.status, 'available');
    assert.equal(summary.counts.staticOperations, 8);
    assert.equal(summary.counts.callSites, 3);
    assert.equal(summary.counts.unresolvedOperations, 4);
    assert.equal(validateScanSummary(summary).status, 'available');
    for (const callSites of [0, 9, 1.5, undefined]) {
      assert.equal(validateScanSummary({ ...summary, counts: { ...summary.counts, callSites } }).status, 'unavailable');
    }
  });
});
