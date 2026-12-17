import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile, writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { release } from 'node:os';
import { browserReferenceIdentity } from '../reference/browser/identity.js';
import { observeGenerationParameters } from '../reference/browser/generation-parameters.js';

const [packageEntry, output] = process.argv.slice(2);
assert.ok(packageEntry && output, 'Expected Playwright entry and report path');
const entry = pathToFileURL(resolve(packageEntry));
const { webkit } = await import(entry.href);
const installed = JSON.parse(await readFile(new URL('./package.json', entry), 'utf8'));
const manifest = JSON.parse(await readFile(new URL('./browsers.json', entry), 'utf8'));
const referenceIdentity = browserReferenceIdentity('webkit', installed, manifest);
assert.ok(['1.56.1', '1.57.0'].includes(referenceIdentity.playwrightVersion));
const report = { schemaVersion: '1.0', revision: process.env.GITHUB_SHA ?? null,
  referenceIdentity, node: process.version, platform: process.platform, architecture: process.arch,
  kernel: release(), status: 'incomplete', observations: [] };
const server = createServer((req, res) => {
  if (req.method !== 'GET' || req.url !== '/') { res.writeHead(404).end(); return; }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'" });
  res.end('<!doctype html><html lang="en"><title>Native generation parameters</title></html>');
});
let browser;
try {
  await new Promise((done, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', done);
  });
  const origin = 'http://127.0.0.1:' + server.address().port;
  browser = await webkit.launch({ headless: true });
  report.browserVersion = browser.version();
  for (let contextIndex = 0; contextIndex < 2; contextIndex++) {
    const context = await browser.newContext({ serviceWorkers: 'block' });
    try {
      await context.route('**/*', route => new URL(route.request().url()).origin === origin
        ? route.continue() : route.abort());
      const page = await context.newPage();
      await page.goto(origin, { timeout: 30000 });
      assert.equal(await page.evaluate(() => globalThis.isSecureContext && Boolean(globalThis.crypto?.subtle)), true);
      const rows = await page.evaluate(observeGenerationParameters, 256);
      assert.equal(rows.length, 4);
      for (const row of rows) {
        assert.equal(row.total, 256);
        assert.equal(row.passed + row.failures.length, row.total);
      }
      const observation = { contextIndex, rows };
      report.observations.push(observation);
      console.log(JSON.stringify({ referenceIdentity, ...observation }));
    } finally {
      await context.close();
    }
  }
  report.status = 'observed';
} finally {
  try { if (browser) await browser.close(); } finally {
    server.closeAllConnections();
    await new Promise(done => server.close(done));
    await writeFile(output, JSON.stringify(report, null, 2) + '\n');
  }
}
