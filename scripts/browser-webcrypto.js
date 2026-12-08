import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { createServer } from 'node:http';
import { readFile, writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

const [engine, packageEntry, output] = process.argv.slice(2);
assert.ok(['chromium', 'firefox', 'webkit'].includes(engine) && packageEntry && output,
  'Usage: node scripts/browser-webcrypto.js <engine> <playwright-core entry> <report path>');
const playwright = await import(pathToFileURL(resolve(packageEntry)).href);
const suites = [
  ['ed25519', 'ed25519', { name: 'Ed25519' }, null],
  ['ecdsa-p256-sha256', 'ec', { name: 'ECDSA', namedCurve: 'P-256' }, 'sha256']
];
const fixtures = suites.map(([id, type, algorithm, digest]) => {
  const pair = crypto.generateKeyPairSync(type, type === 'ec' ? { namedCurve: 'prime256v1' } : {});
  const message = Buffer.from('CryptoBridge browser interoperability');
  return { id, algorithm, message: [...message],
    spki: [...pair.publicKey.export({ format: 'der', type: 'spki' })],
    signature: [...crypto.sign(digest, message, { key: pair.privateKey, dsaEncoding: 'ieee-p1363' })] };
});
const routes = new Map([
  ['/', ['text/html; charset=utf-8', '<!doctype html><html lang="en"><title>Web Crypto reference</title><body></body></html>']],
  ['/checks.js', ['text/javascript; charset=utf-8', await readFile(new URL('../reference/browser/checks.js', import.meta.url))]],
  ['/webcrypto.js', ['text/javascript; charset=utf-8', await readFile(new URL('../packages/bridge/webcrypto.js', import.meta.url))]]
]);
const server = createServer((req, res) => {
  const route = req.method === 'GET' && routes.get(req.url);
  if (!route) { res.writeHead(404).end(); return; }
  res.writeHead(200, { 'Content-Type': route[0], 'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; script-src 'self'; connect-src 'self'" });
  res.end(route[1]);
});
let browser;
const report = { engine, node: process.version, platform: process.platform,
  revision: process.env.GITHUB_SHA ?? null, fixtures, status: 'failed' };
try {
  await new Promise((done, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', done);
  });
  const origin = 'http://127.0.0.1:' + server.address().port;
  browser = await playwright[engine].launch({ headless: true });
  report.browserVersion = browser.version();
  const context = await browser.newContext({ serviceWorkers: 'block' });
  await context.route('**/*', route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    return route.abort();
  });
  const page = await context.newPage();
  await page.goto(origin, { timeout: 30000 });
  const result = await page.evaluate(async fixtures => (await import('/checks.js')).checkBrowser(fixtures), fixtures);
  report.secureContext = result.secureContext;
  report.results = result.results;
  assert.equal(result.secureContext, true);
  assert.deepEqual(result.results.map(row => row.id), suites.map(([id]) => id));
  for (const row of result.results) {
    if (engine === 'webkit' && row.id === 'ed25519' && row.status === 'unsupported' &&
        row.operation === 'generate' && row.error === 'NotSupportedError') continue;
    assert.equal(row.status, 'passed', row.id + ' must be supported');
    const fixture = fixtures.find(item => item.id === row.id);
    const digest = suites.find(([id]) => id === row.id)[3];
    const key = crypto.createPublicKey({ key: Buffer.from(row.spki), format: 'der', type: 'spki' });
    assert.equal(crypto.verify(digest, Buffer.from(fixture.message),
      { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(row.signature)), true, row.id + ' browser to Node verification');
    row.browserToNodeVerified = true;
  }
  report.status = 'passed';
  console.log(JSON.stringify({ engine, browserVersion: report.browserVersion,
    suites: report.results.map(({ id, status, browserToNodeVerified }) => ({ id, status, browserToNodeVerified })) }));
} catch (error) {
  report.error = { name: error.name, message: error.message };
  throw error;
} finally {
  try { if (browser) await browser.close(); } finally {
    server.closeAllConnections();
    await new Promise(done => server.close(done));
    await writeFile(output, JSON.stringify(report, null, 2) + '\n');
  }
}
