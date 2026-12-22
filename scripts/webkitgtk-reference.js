import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { createServer } from 'node:http';
import { spawn, execFileSync } from 'node:child_process';
import { readFile, writeFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { release } from 'node:os';
import { assertPatchedWebKitEvidence, currentWebKitReference } from '../reference/browser/patched-gate.js';

const output = process.argv[2];
assert.ok(output, 'Expected report path');
const version = name => execFileSync('dpkg-query', ['-W', '-f=${Version}', name], { encoding: 'utf8' }).trim();
const packageVersion = version('webkitgtk-webdriver');
const report = { schemaVersion: '1.0', revision: process.env.GITHUB_SHA ?? null,
  packageVersion, enginePackage: version('libwebkit2gtk-4.1-0'), node: process.version,
  platform: process.platform, architecture: process.arch, kernel: release(),
  status: 'failed', fixedWidth: [], samples: [], observations: [] };
const routes = new Map([
  ['/', ['text/html; charset=utf-8', '<!doctype html><html lang="en"><title>WebKitGTK reference</title></html>']],
  ...['checks.js', 'generation-parameters.js'].map(name => ['/' + name, ['text/javascript; charset=utf-8',
    new URL('../reference/browser/' + name, import.meta.url)]]),
  ['/webcrypto.js', ['text/javascript; charset=utf-8', new URL('../packages/bridge/webcrypto.js', import.meta.url)]]
]);
for (const route of routes.values()) if (route[1] instanceof URL) route[1] = await readFile(route[1]);
const server = createServer((req, res) => {
  const route = req.method === 'GET' && routes.get(req.url);
  if (!route) { res.writeHead(404).end(); return; }
  res.writeHead(200, { 'Content-Type': route[0], 'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; script-src 'self'; connect-src 'self'" });
  res.end(route[1]);
});
const port = 4444;
const endpoint = 'http://127.0.0.1:' + port;
let driver, driverError, session;
async function command(method, path, body, timeout = 60000) {
  const response = await fetch(endpoint + path, { method, signal: AbortSignal.timeout(timeout),
    ...(body === undefined ? {} : { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }) });
  const result = await response.json();
  if (!response.ok || result.value?.error) throw new Error('WebDriver: ' + (result.value?.error ?? response.status) +
    ' ' + (result.value?.message ?? ''));
  return result.value;
}
async function evaluate(module, name, args) {
  const value = await command('POST', '/session/' + session + '/execute/async', {
    script: "const [module, name, args, done] = arguments; import(module).then(m => m[name](...args)).then(value => done({ok:true,value}), error => done({ok:false,name:error.name,message:error.message}));",
    args: [module, name, args]
  }, 125000);
  if (!value?.ok) throw new Error(value?.name + ': ' + value?.message);
  return value.value;
}
async function closeSession() {
  if (!session) return;
  const id = session; session = undefined;
  await command('DELETE', '/session/' + id);
}
const suites = [
  ['ed25519', 'ed25519', { name: 'Ed25519' }, null],
  ['ecdsa-p256-sha256', 'ec', { name: 'ECDSA', namedCurve: 'P-256' }, 'sha256']
];
function fixtures() {
  return suites.map(([id, type, algorithm, digest]) => {
    const pair = crypto.generateKeyPairSync(type, type === 'ec' ? { namedCurve: 'prime256v1' } : {});
    const message = Buffer.from('CryptoBridge browser interoperability');
    return { id, algorithm, message: [...message], spki: [...pair.publicKey.export({ format: 'der', type: 'spki' })],
      signature: [...crypto.sign(digest, message, { key: pair.privateKey, dsaEncoding: 'ieee-p1363' })] };
  });
}
try {
  assert.equal(packageVersion, currentWebKitReference.packageVersion);
  assert.equal(report.enginePackage, packageVersion);
  await new Promise((done, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', done); });
  const origin = 'http://127.0.0.1:' + server.address().port;
  driver = spawn('WebKitWebDriver', ['--host=127.0.0.1', '--port=' + port], { stdio: ['ignore', 'inherit', 'inherit'] });
  driver.on('error', error => { driverError = error; });
  let ready = false;
  for (let i = 0; i < 60; i++) {
    if (driverError || driver.exitCode !== null) throw driverError ?? new Error('WebDriver exited');
    try { const status = await command('GET', '/status', undefined, 1000); if (status?.ready) { ready = true; break; } } catch {}
    await delay(500);
  }
  assert.ok(ready, 'WebDriver not ready');
  const fixed = JSON.parse(await readFile(new URL('../reference/browser/fixed-width-ed25519.json', import.meta.url), 'utf8'));
  const vectors = fixed.vectors.map(row => {
    const message = Buffer.from(fixed.message, 'hex'), spki = Buffer.from(row.spki, 'hex'), signature = Buffer.from(row.signature, 'hex');
    const key = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
    assert.equal(crypto.verify(null, message, key, signature), true);
    const jwk = key.export({ format: 'jwk' }), raw = Buffer.from(jwk.x, 'base64url');
    assert.equal(raw.length, 32);
    assert.deepEqual(raw, spki.subarray(12));
    return { id: row.id, message: [...message], spki: [...spki], signature: [...signature], raw: [...raw], jwk };
  });
  for (let contextIndex = 0; contextIndex < 4; contextIndex++) {
    const opened = await command('POST', '/session', { capabilities: { alwaysMatch: {
      browserName: 'MiniBrowser', 'webkitgtk:browserOptions': {
        binary: '/usr/lib/x86_64-linux-gnu/webkit2gtk-4.1/MiniBrowser', args: ['--automation']
      }
    } } });
    session = opened.sessionId;
    assert.ok(typeof session === 'string' && session.length > 0);
    report.browserVersion = opened.capabilities.browserVersion;
    assert.equal(report.browserVersion, currentWebKitReference.browserVersion);
    try {
      await command('POST', '/session/' + session + '/timeouts', { script: 120000, pageLoad: 30000 });
      await command('POST', '/session/' + session + '/url', { url: origin });
      const state = await command('POST', '/session/' + session + '/execute/sync', {
        script: 'return globalThis.isSecureContext && Boolean(globalThis.crypto?.subtle);', args: [] });
      assert.equal(state, true);
      if (contextIndex === 0) report.fixedWidth = await evaluate('/checks.js', 'checkFixedWidthEd25519', [vectors]);
      for (let i = 0; i < (contextIndex === 0 ? 16 : 4); i++) {
        const sample = { index: report.samples.length, contextIndex, status: 'failed' };
        report.samples.push(sample);
        try {
          const source = fixtures();
          const result = await evaluate('/checks.js', 'checkBrowser', [source]);
          assert.equal(result.secureContext, true);
          assert.deepEqual(result.results.map(row => row.id), suites.map(row => row[0]));
          for (const row of result.results) {
            assert.equal(row.status, 'passed');
            const key = crypto.createPublicKey({ key: Buffer.from(row.spki), format: 'der', type: 'spki' });
            assert.equal(crypto.verify(suites.find(item => item[0] === row.id)[3],
              Buffer.from(source.find(item => item.id === row.id).message),
              { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(row.signature)), true);
            row.browserToNodeVerified = true;
          }
          sample.results = result.results;
          sample.status = 'passed';
        } catch (error) { sample.error = { name: error.name, message: error.message }; }
      }
      const rows = await evaluate('/generation-parameters.js', 'observeGenerationParameters', [256]);
      report.observations.push({ contextIndex, rows });
      console.log(JSON.stringify({ contextIndex, rows }));
    } finally { await closeSession(); }
  }
  console.log(JSON.stringify({ packageVersion: report.packageVersion, enginePackage: report.enginePackage,
    browserVersion: report.browserVersion, fixedWidth: report.fixedWidth,
    samples: report.samples.map(({ index, contextIndex, status, results, error }) => ({ index, contextIndex, status,
      results: results?.map(({ id, status, browserToNodeVerified }) => ({ id, status, browserToNodeVerified })), error })) }));
  assertPatchedWebKitEvidence(report);
  report.status = 'passed';
} catch (error) {
  report.error = { name: error.name, message: error.message };
  throw error;
} finally {
  try { await closeSession(); } finally {
    driver?.kill('SIGTERM');
    server.closeAllConnections();
    await new Promise(done => server.close(done));
    await writeFile(output, JSON.stringify(report, null, 2) + '\n');
  }
}
