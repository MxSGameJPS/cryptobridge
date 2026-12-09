import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { createServer } from 'node:http';
import { readFile, writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { release } from 'node:os';
import { browserReferenceIdentity } from '../reference/browser/identity.js';
import { classifyFixedWidth } from '../reference/browser/outcomes.js';

const [engine, packageEntry, output] = process.argv.slice(2);
assert.ok(['chromium', 'firefox', 'webkit'].includes(engine) && packageEntry && output,
  'Usage: node scripts/browser-webcrypto.js <engine> <playwright-core entry> <report path>');
const entryUrl = pathToFileURL(resolve(packageEntry));
const playwright = await import(entryUrl.href);
const installedPackage = JSON.parse(await readFile(new URL('./package.json', entryUrl), 'utf8'));
const browserManifest = JSON.parse(await readFile(new URL('./browsers.json', entryUrl), 'utf8'));
const suites = [
  ['ed25519', 'ed25519', { name: 'Ed25519' }, null],
  ['ecdsa-p256-sha256', 'ec', { name: 'ECDSA', namedCurve: 'P-256' }, 'sha256']
];
const createFixtures = () => suites.map(([id, type, algorithm, digest]) => {
  const pair = crypto.generateKeyPairSync(type, type === 'ec' ? { namedCurve: 'prime256v1' } : {});
  const message = Buffer.from('CryptoBridge browser interoperability');
  return { id, algorithm, message: [...message],
    spki: [...pair.publicKey.export({ format: 'der', type: 'spki' })],
    signature: [...crypto.sign(digest, message, { key: pair.privateKey, dsaEncoding: 'ieee-p1363' })] };
});
const fixtures = createFixtures();
const fixed = JSON.parse(await readFile(new URL('../reference/browser/fixed-width-ed25519.json', import.meta.url)));
const fixedVectors = fixed.vectors.map(row => {
  const message = Buffer.from(fixed.message, 'hex');
  const spki = Buffer.from(row.spki, 'hex');
  const signature = Buffer.from(row.signature, 'hex');
  const key = crypto.createPublicKey({ key: spki, type: 'spki', format: 'der' });
  assert.equal(crypto.verify(null, message, key, signature), true);
  const jwk = key.export({ format: 'jwk' });
  const raw = Buffer.from(jwk.x, 'base64url');
  assert.equal(raw.length, 32);
  assert.deepEqual(raw, spki.subarray(12));
  return { id: row.id, message: [...message], spki: [...spki], signature: [...signature], raw: [...raw], jwk };
});
const sampleCount = engine === 'webkit' ? 16 : 4;
const routes = new Map([
  ['/', ['text/html; charset=utf-8', '<!doctype html><html lang="en"><title>Web Crypto reference</title><body></body></html>']],
  ['/generation.js', ['text/javascript; charset=utf-8', await readFile(new URL('../reference/browser/generation.js', import.meta.url))]],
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
  revision: process.env.GITHUB_SHA ?? null, fixtures, status: 'failed',
  architecture: process.arch, kernel: release(),
  referenceIdentity: browserReferenceIdentity(engine, installedPackage, browserManifest) };
try {
  await new Promise((done, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', done);
  });
  const origin = 'http://127.0.0.1:' + server.address().port;
  browser = await playwright[engine].launch({ headless: true });
  report.browserVersion = browser.version();
  async function openContext() {
    const context = await browser.newContext({ serviceWorkers: 'block' });
    try {
      await context.route('**/*', route => {
        if (new URL(route.request().url()).origin === origin) return route.continue();
        return route.abort();
      });
      const page = await context.newPage();
      await page.goto(origin, { timeout: 30000 });
      return { context, page };
    } catch (error) {
      await context.close();
      throw error;
    }
  }
  const { page } = await openContext();
  report.fixedWidth = await page.evaluate(async vectors =>
    (await import('/checks.js')).checkFixedWidthEd25519(vectors), fixedVectors);
  report.samples = [];
  for (let index = 0; index < sampleCount; index++) {
    const sampleFixtures = index === 0 ? fixtures : createFixtures();
    const sample = { index, fixtures: sampleFixtures, status: 'failed' };
    report.samples.push(sample);
    try {
      const result = await page.evaluate(async fixtures => (await import('/checks.js')).checkBrowser(fixtures), sampleFixtures);
      sample.secureContext = result.secureContext;
      sample.results = result.results;
      sample.inventory = result.inventory;
      sample.capabilities = result.capabilities;
      assert.equal(result.secureContext, true);
      assert.deepEqual(result.results.map(row => row.id), suites.map(([id]) => id));
      for (const row of result.results) {
        assert.equal(row.status, 'passed', row.id + ' must be supported');
        const fixture = sampleFixtures.find(item => item.id === row.id);
        const digest = suites.find(([id]) => id === row.id)[3];
        const key = crypto.createPublicKey({ key: Buffer.from(row.spki), format: 'der', type: 'spki' });
        assert.equal(crypto.verify(digest, Buffer.from(fixture.message),
          { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(row.signature)), true, row.id + ' browser to Node verification');
        row.browserToNodeVerified = true;
      }
      sample.status = 'passed';
    } catch (error) {
      sample.error = { name: error.name, message: error.message };
    }
  }
  report.nativeGeneration = await page.evaluate(async count =>
    (await import('/generation.js')).observeNativeGeneration(globalThis.crypto.subtle, count),
    engine === 'webkit' ? 128 : 16);
  console.log(JSON.stringify({ engine, referenceIdentity: report.referenceIdentity,
    architecture: report.architecture, kernel: report.kernel, nativeGeneration: report.nativeGeneration }));
  if (engine === 'webkit') {
    const fresh = await openContext();
    try {
      report.freshContextGeneration = await fresh.page.evaluate(async () =>
        (await import('/generation.js')).observeNativeGeneration(globalThis.crypto.subtle, 128));
      console.log(JSON.stringify({ engine, freshContextGeneration: report.freshContextGeneration }));
    } finally {
      await fresh.context.close();
    }
  }
  const first = report.samples[0];
  for (const field of ['secureContext', 'results', 'inventory', 'capabilities']) report[field] = first[field];
  const failures = report.samples.filter(sample => sample.status !== 'passed').map(({ index, error }) => ({ index, error }));
  const { failures: fixedFailures, nativeLimitations } = classifyFixedWidth(engine, report.browserVersion, report.fixedWidth);
  report.nativeLimitations = nativeLimitations;
  console.log(JSON.stringify({ engine, browserVersion: report.browserVersion, fixedWidth: report.fixedWidth, nativeLimitations,
    samples: { total: sampleCount, passed: sampleCount - failures.length, failures } }));
  assert.equal(fixedFailures.length + failures.length, 0, 'Browser reference failures: ' +
    JSON.stringify({ fixedFailures, failures }));
  report.status = 'passed';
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
