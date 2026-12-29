import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { scan, scanRestricted } from '../packages/scanner/scan.js';
import { openScope } from '../packages/core/read-source.js';
import { createReportExecutor } from '../packages/agents/executor.js';
import { createReportProtocol } from '../packages/agents/protocol.js';
import { summarizeRestrictedScan } from '../packages/agents/scan-summary.js';
import { exportRegisteredCbom } from '../packages/agents/cbom-export.js';
import { toCbom } from '../packages/reports/cbom.js';
import { renderReport } from '../packages/reports/html.js';

const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
const marker = 'zzMarkerKeyValue';
// EN: One source per group; every key value and text carries the marker.
// ES: Una fuente por grupo; cada valor de clave y texto lleva el marcador.
// PT: Uma fonte por grupo; todo valor de chave e texto carrega o marcador.
const sources = {
  'native.mjs': `import * as c from 'node:crypto';
c.generateKeySync('aes', {length: 256});
c.argon2Sync('argon2id', {message: '${marker}'});
c.argon2Sync('argon2i', {message: '${marker}'});
c.argon2Sync('argon2d', {message: '${marker}'});
const key = c.createPrivateKey({key: {kty: 'AKP', alg: 'ML-DSA-65', pub: '${marker}', priv: '${marker}'}, format: 'jwk'});
c.publicEncrypt('${marker}', '${marker}');
c.diffieHellman({privateKey: '${marker}', publicKey: '${marker}'});
`,
  'web.mjs': `export {};
crypto.subtle.exportKey('jwk', '${marker}');
crypto.subtle.encapsulateBits('ML-KEM-768', '${marker}');
crypto.subtle.importKey('jwk', {kty: 'EC', crv: 'secp256k1', x: '${marker}', y: '${marker}', d: '${marker}'}, chosen, true, []);
`,
  'jose.mjs': `import * as j from 'jose';
j.exportJWK('${marker}');
j.importJWK({kty: 'oct', k: '${marker}'});
new j.UnsecuredJWT({sub: '${marker}'}).encode();
new j.GeneralSign('${marker}').addSignature('${marker}').setProtectedHeader({alg: 'ML-DSA-44', kid: '${marker}'}).sign();
new j.GeneralEncrypt('${marker}').setProtectedHeader({enc: 'A256GCM'}).addRecipient('${marker}').setUnprotectedHeader({alg: 'A256KW'}).encrypt();
`
};

test('key values never appear in any output and every new use survives CLI, API and agent', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'cryptobridge-key-operations-'));
  const root = join(workspace, 'app');
  try {
    await mkdir(root);
    await writeFile(join(root, 'package.json'), '{"name":"fixture","version":"1.0.0","private":true}');
    for (const [name, source] of Object.entries(sources)) await writeFile(join(root, name), source);
    const result = await scan(root);
    const uses = result.operations.map(item => [item.file, item.method, item.purpose, item.algorithm]);
    for (const expected of [
      ['native.mjs', 'generateKeySync', 'key-generation', 'AES'], ['native.mjs', 'argon2Sync', 'key-derivation', 'Argon2id'],
      ['web.mjs', 'exportKey', 'key-export', null], ['web.mjs', 'encapsulateBits', 'encapsulation', 'ML-KEM'],
      ['jose.mjs', 'GeneralSign.sign', 'signature', 'ML-DSA'], ['jose.mjs', 'exportJWK', 'key-export', null]
    ]) assert.ok(uses.some(use => String(use) === String(expected)), expected.join(' '));

    const command = spawnSync(process.execPath, [cli, 'scan', root], { encoding: 'utf8', timeout: 30000 });
    assert.ifError(command.error);
    const report = JSON.parse(command.stdout);
    assert.deepEqual(report.operations.map(({ status, risk, ...item }) => item), result.operations);

    const restricted = await scanRestricted(await openScope(root));
    const summary = summarizeRestrictedScan(restricted);
    assert.equal(summary.counts.staticOperations, result.operations.length);
    const executor = await createReportExecutor(workspace, { reports: [], projects: [{ id: 'app', path: 'app' }] });
    const protocol = createReportProtocol(executor);
    await protocol({ jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    await protocol({ jsonrpc: '2.0', method: 'notifications/initialized' });
    const response = await protocol({ jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: { name: 'scan_project', arguments: { projectId: 'app' } } });
    assert.deepEqual(JSON.parse(response.result.content[0].text), summary);

    const outputs = [JSON.stringify(result), command.stdout, command.stderr, JSON.stringify(restricted),
      response.result.content[0].text, JSON.stringify(toCbom(report)), JSON.stringify(toCbom(report, { includeLocations: true })),
      ...['en', 'pt', 'es'].map(lang => renderReport(report, { lang, project: 'app' }))];
    for (const output of outputs) assert.ok(!output.includes(marker));
    assert.ok(outputs.at(-2).includes('exportação de chave'));
    assert.ok(outputs.at(-1).includes('exportación de clave'));
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('CBOM keeps each new purpose and family, also through the restricted export', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'cryptobridge-key-cbom-'));
  try {
    for (const [name, source] of Object.entries(sources)) await writeFile(join(workspace, name), source);
    const command = spawnSync(process.execPath, [cli, 'scan', workspace], { encoding: 'utf8', timeout: 30000 });
    assert.ifError(command.error);
    const result = JSON.parse(command.stdout);
    const text = JSON.stringify(toCbom(result));
    for (const value of ['key-export', 'AES', 'Argon2d', 'Argon2i', 'Argon2id', 'ML-DSA', 'block-cipher', 'kdf']) {
      assert.ok(text.includes(value), value);
    }
    for (const operation of result.operations) {
      const exported = exportRegisteredCbom({ ...result, operations: [operation], findings: [] });
      assert.notEqual(exported.status, 'unavailable', operation.method + ' ' + operation.algorithm);
    }
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});
