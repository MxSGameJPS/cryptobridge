import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cryptoApis } from '../packages/scanner/crypto-api-catalog.js';
import { analyzeSource } from '../packages/scanner/semantic.js';
import { scan } from '../packages/scanner/index.js';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const inspect = source => analyzeSource('fixture.mjs', source);

test('all auxiliary catalogue entries produce separate located evidence across import forms', () => {
  for (const [library, entries] of Object.entries(cryptoApis)) {
    for (const [method, entry] of Object.entries(entries)) {
      if (entry.classification !== 'auxiliary') continue;
      const [head, tail] = method.split('.');
      const suffix = tail ? '.' + tail : '';
      const prefix = ['X509Certificate', 'Certificate', 'Agent'].includes(method) ? 'new ' : '';
      const forms = library === 'webcrypto-root' ? [
        ['export {};', 'globalThis.crypto.' + method],
        ["import {webcrypto as w} from 'node:crypto';", 'w.' + method]
      ] : [
        ["import {" + head + " as r} from '" + library + "';", 'r' + suffix],
        ["import * as c from '" + library + "';", 'c.' + method],
        ["import c from '" + library + "';", "c['" + head + "']" + suffix],
        ["const c = require('" + library + "');", 'c.' + method],
        ["const {" + head + ": r} = require('" + library + "');", 'r' + suffix]
      ];
      for (const [declaration, call] of forms) {
        const source = declaration + '\n  ' + prefix + call + '(unknown);';
        const result = inspect(source);
        assert.deepEqual(result.operations, [], source);
        assert.equal(result.nativeCalls, undefined, source);
        assert.equal(result.escapedCryptoBinding, undefined, source);
        assert.equal(result.unresolvedCryptoAcquisition, undefined, source);
        assert.equal(result.unsupportedLibraries, undefined, source);
        const [item] = result.auxiliaryOperations ?? [];
        assert.equal(result.auxiliaryOperations?.length, 1, source);
        assert.deepEqual(item, { file: 'fixture.mjs', line: 2, column: 3, library, method, category: entry.category }, source);
        assert.ok(item.category, source);
      }
      for (const source of [
        'function ' + head + '() {} ' + prefix + head + suffix + '(unknown);',
        'function f(' + head + ') { ' + prefix + head + suffix + '(unknown); }',
        'const c = {}; ' + prefix + 'c.' + method + '(unknown);',
        'function f(crypto) { crypto.' + method + '(unknown); }'
      ]) assert.deepEqual(inspect(source).auxiliaryOperations ?? [], [], source);
    }
  }
});

test('TLS captures only literal options and leaves uncertain calls as warnings', () => {
  const source = "import tls from 'node:tls';\ntls.connect(443, 'host', {minVersion: 'TLSv1.2', maxVersion: version, ciphers: 'HIGH', key: 'private-value'});";
  const result = inspect(source);
  assert.deepEqual(result.auxiliaryOperations?.[0]?.parameters, { minVersion: 'TLSv1.2', ciphers: 'HIGH' });
  assert.ok(!JSON.stringify(result).includes('private-value'));
  for (const [library, call] of [['tls', 'c.createServer'], ['tls', 'c.createSecureContext'],
    ['https', 'c.createServer'], ['https', 'new c.Agent'], ['http2', 'c.createSecureServer']]) {
    const result = inspect("import c from '" + library + "'; " + call +
      "({minVersion: 'TLSv1.2', maxVersion: 'TLSv1.3', ciphers: 'HIGH'});");
    assert.deepEqual(result.auxiliaryOperations?.[0]?.parameters,
      { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.3', ciphers: 'HIGH' }, call);
  }
  for (const call of ["tls.connect({...other, minVersion: 'TLSv1.3'});", "tls.createServer(options);",
    "tls.createSecureContext({minVersion: dynamic});"]) {
    assert.equal(inspect("import tls from 'tls'; " + call).auxiliaryOperations?.[0]?.parameters, undefined, call);
  }
  for (const source of ["let tls = require('tls'); tls.connect(o);",
    "import('node:tls').then(t => t.connect(o));",
    String.raw`import('node:tls').then(t => t.c\u006fnnect(o));`,
    "export * from 'node:tls';", "import https from 'https'; https.createServer?.(o);",
    "import {Agent} from 'https'; class A extends Agent {}", "import https from 'https'; use(https.createServer);"]) {
    const result = inspect(source);
    assert.deepEqual(result.auxiliaryOperations ?? [], [], source);
    assert.ok(result.escapedCryptoBinding || result.unresolvedCryptoAcquisition, source);
  }
  for (const source of ["import https from 'https'; https.get(o); https.request(o);",
    "import {Agent} from 'https'; x instanceof Agent;", "import https from 'https'; https.request(o);", "fetch(url);"]) {
    const result = inspect(source);
    assert.deepEqual(result.auxiliaryOperations ?? [], [], source);
    assert.equal(result.nativeCalls, undefined, source);
    assert.equal(result.escapedCryptoBinding, undefined, source);
  }
});

test('replaced auxiliary bindings are not attributed as calls', () => {
  for (const source of [
    "import https from 'https'; https.createServer = other; https.createServer(o);",
    "const tls = require('tls'); tls.connect = other; tls.connect(o);",
    "import {randomBytes} from 'crypto'; randomBytes = other; randomBytes(1);",
    "import c from 'crypto'; c.randomBytes = other; c.randomBytes(1);",
    "import jose from 'jose'; jose.decodeJwt = other; jose.decodeJwt(t);"
  ]) {
    const result = inspect(source);
    assert.deepEqual(result.auxiliaryOperations, [], source);
    assert.ok(result.nativeCalls?.length || result.escapedCryptoBinding || result.unsupportedLibraries, source);
  }
});

test('auxiliary limit is separate from confirmed evidence and warning limits', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cb-auxiliary-'));
  try {
    const source = "require('node:crypto').randomBytes(1);\n".repeat(2001) + "require('node:crypto').createHash('sha256');";
    await writeFile(join(root, 'app.mjs'), source);
    const result = await scan(root);
    assert.equal(result.auxiliaryOperations?.length, 2000);
    assert.equal(result.auxiliaryOperationsTruncated, true);
    assert.equal(result.coverage.truncated, false);
    assert.equal(result.operations.length, 1);
    assert.deepEqual(result.semanticSkipped, []);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('API, CLI, restricted MCP and HTML agree on every category without affecting policy consumers', async () => {
  const { spawnSync } = await import('node:child_process');
  const { fileURLToPath } = await import('node:url');
  const { createReportExecutor } = await import('../packages/agents/executor.js');
  const { createReportProtocol } = await import('../packages/agents/protocol.js');
  const { renderReport, reportView } = await import('../packages/reports/html.js');
  const { summaryLines } = await import('../packages/cli/summary.js');
  const { toCbom } = await import('../packages/reports/cbom.js');
  const { compareReports } = await import('../packages/reports/diff.js');
  const { mkdir } = await import('node:fs/promises');
  const workspace = await mkdtemp(join(tmpdir(), 'cb-aux-consumers-'));
  const root = join(workspace, 'app');
  // EN: Construct the inert source fixture explicitly; it is never inserted into a DOM.
  // ES: Construye explícitamente el ejemplo de código inerte; nunca se inserta en un DOM.
  // PT: Constrói explicitamente o código de teste inerte; nunca é inserido em um DOM.
  const hostileTag = String.fromCharCode(60) + 'script' + String.fromCharCode(62);
  try {
    await mkdir(root);
    await writeFile(join(root, 'package.json'), '{"name":"fixture","version":"1.0.0","private":true}');
    await writeFile(join(root, 'app.mjs'), [
      "import * as c from 'node:crypto';",
      "import {decodeJwt, decodeProtectedHeader} from 'jose';",
      "import jwt from 'jsonwebtoken'; import jws from 'jws';",
      "import tls from 'tls'; import https from 'https'; import http2 from 'http2';",
      'c.randomBytes(16); c.randomUUID(); c.timingSafeEqual(a, b); c.checkPrime(p);',
      'new c.X509Certificate(cert); crypto.getRandomValues(buf);',
      'decodeJwt(t); decodeProtectedHeader(t); jwt.decode(t); jws.decode(t);',
      "tls.connect({minVersion: 'TLSv1.2', ciphers: " + JSON.stringify(hostileTag) + "});",
      'https.createServer(o); http2.createSecureServer(o); new https.Agent(o);'
    ].join('\n'));
    const result = await scan(root);
    assert.equal(result.auxiliaryOperations.length, 14);
    assert.equal(result.auxiliaryOperations.find(item => item.method === 'connect').parameters.ciphers, hostileTag);
    assert.equal(new Set(result.auxiliaryOperations.map(item => item.category)).size, 7);
    assert.deepEqual(result.operations, []);
    assert.deepEqual(result.semanticSkipped, []);
    const cli = fileURLToPath(new URL('../packages/cli/index.js', import.meta.url));
    const run = (...args) => {
      const command = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 30000 });
      assert.ifError(command.error);
      return { status: command.status, report: JSON.parse(command.stdout) };
    };
    const { report } = run('scan', root);
    assert.deepEqual(report.auxiliaryOperations, result.auxiliaryOperations);
    assert.deepEqual(report.operations, []);
    const clean = { ...report, auxiliaryOperations: [], auxiliaryOperationsTruncated: false };
    const capped = { ...report, auxiliaryOperationsTruncated: true };
    assert.deepEqual(reportView(report), reportView(clean));
    const cbomOptions = { timestamp: '2026-01-01T00:00:00.000Z', serialNumber: 'urn:uuid:12345678-1234-1234-1234-123456789abc' };
    assert.deepEqual(toCbom(capped, cbomOptions), toCbom(clean, cbomOptions));
    assert.deepEqual(compareReports(clean, capped), compareReports(clean, clean));
    assert.deepEqual(run('plan', root).report.migration, []);
    const policyPath = fileURLToPath(new URL('../policies/example.json', import.meta.url));
    const checked = run('check', root, '--policy', policyPath);
    assert.equal(checked.status, 0);
    assert.deepEqual(checked.report.blockedOperations, []);
    assert.equal(checked.report.auxiliaryOperations.length, 14);
    const executor = await createReportExecutor(workspace, { reports: [], projects: [{ id: 'app', path: 'app' }] });
    const protocol = createReportProtocol(executor);
    await protocol({ jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
    await protocol({ jsonrpc: '2.0', method: 'notifications/initialized' });
    const response = await protocol({ jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: { name: 'scan_project', arguments: { projectId: 'app' } } });
    const summary = JSON.parse(response.result.content[0].text);
    assert.equal(summary.counts.auxiliaryOperations, 14);
    assert.equal(summary.counts.staticOperations, 0);
    assert.equal(summary.auxiliaryOperationsTruncated, false);
    assert.ok(!JSON.stringify(summary).includes('app.mjs'));
    for (const [lang, title] of [['en', 'Auxiliary calls'], ['pt', 'Chamadas auxiliares'], ['es', 'Llamadas auxiliares']]) {
      const html = renderReport(capped, { lang, project: 'fixture' });
      assert.ok(html.includes('<section id="auxiliary"><details><summary>' + title + ': 14'));
      assert.ok(html.includes('&lt;script&gt;'));
      assert.ok(!html.includes('ciphers: ' + hostileTag));
      assert.ok(summaryLines(capped, { lang, project: 'fixture', path: join(root, 'report.html'), version: 'test' }).includes(title + ': 14'));
    }
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('untracked decoder references produce coverage warnings rather than invented calls', () => {
  for (const [library, source] of [
    ['jose', "import {decodeJwt} from 'jose'; let d = decodeJwt; d(t);"],
    ['jose', "import {decodeProtectedHeader} from 'jose'; use(decodeProtectedHeader);"],
    ['jsonwebtoken', "const jwt = require('jsonwebtoken'); let f = jwt.decode; f(t);"],
    ['jws', "import {decode} from 'jws'; let d = decode; d(t);"]
  ]) {
    const result = inspect(source);
    assert.deepEqual(result.auxiliaryOperations, [], source);
    assert.deepEqual(result.operations, [], source);
    assert.ok(result.unsupportedLibraries?.includes(library) || result.escapedCryptoBinding, source);
  }
});
