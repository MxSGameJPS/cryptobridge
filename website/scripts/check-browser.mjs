import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdir, readFile } from 'node:fs/promises';
import { resolve, extname, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { copy } from '../content/copy.js';

const { chromium } = await import(pathToFileURL(process.argv[2]).href);
const root = resolve('out');
const deployment = JSON.parse(await readFile(new URL('../vercel.json', import.meta.url), 'utf8'));
const headerMap = source => Object.fromEntries(deployment.headers.find(rule => rule.source === source).headers.map(({ key, value }) => [key, value]));
const commonHeaders = headerMap('/(.*)');
const workerHeaders = headerMap('/playground/worker.mjs');
assert.match(workerHeaders['Content-Security-Policy'], /connect-src 'none'/);
const serverRequests = [];
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.txt': 'text/plain; charset=utf-8', '.svg': 'image/svg+xml', '.json': 'application/json' };
const server = createServer(async (req, res) => {
  try {
    const pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
    serverRequests.push({ pathname, method: req.method });
    if (pathname === '/__test__/network-worker.mjs') {
      res.writeHead(200, { ...commonHeaders, ...workerHeaders, 'Content-Type': types['.mjs'] });
      res.end("self.onmessage = async () => { let blocked = false; let evalBlocked = false; try { await fetch('/__test__/blocked'); } catch { blocked = true; } try { new Function('return 1')(); } catch { evalBlocked = true; } self.postMessage({ blocked, evalBlocked }); };");
      return;
    }
    const file = resolve(root, '.' + (pathname.endsWith('/') ? pathname + 'index.html' : pathname));
    if (!file.startsWith(root + sep)) { res.writeHead(403).end(); return; }
    const data = await readFile(file);
    res.writeHead(200, { ...commonHeaders, ...(pathname === '/playground/worker.mjs' ? workerHeaders : {}), 'Content-Type': types[extname(file)] || 'application/octet-stream' }).end(data);
  } catch { res.writeHead(404).end(); }
});
await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
const origin = 'http://127.0.0.1:' + server.address().port;
let browser;
try {
  browser = await chromium.launch({ headless: true });
  await mkdir('browser-evidence', { recursive: true });
  for (const [locale, path, lang] of [['en','/','en'],['pt-br','/pt-br/','pt-BR'],['es','/es/','es']]) {
    for (const width of [1440, 360]) {
      const context = await browser.newContext({ viewport: { width, height: 900 }, permissions: ['clipboard-read', 'clipboard-write'] });
      const page = await context.newPage();
      const errors = [];
      page.on('pageerror', error => errors.push(error.message));
      page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()); });
      await page.goto(origin + path, { waitUntil: 'networkidle' });
      assert.equal(await page.locator('html').getAttribute('lang'), lang);
      assert.equal(await page.locator('html').getAttribute('translate'), 'no');
      assert.equal(await page.locator('meta[name="google"]').getAttribute('content'), 'notranslate');
      assert.equal(await page.locator('h1').innerText(), copy[locale].title);
      await page.screenshot({ path: 'browser-evidence/' + locale + '-' + width + '.png', fullPage: true });
      const tab = page.getByRole('button', { name: copy[locale].demoTabs[1], exact: true });
      await tab.click();
      await page.waitForFunction(label => [...document.querySelectorAll('button')].some(button => button.textContent === label && button.getAttribute('aria-pressed') === 'true'), copy[locale].demoTabs[1]);
      assert.ok((await page.locator('#demo').innerText()).includes('verify-context'));
      await page.getByRole('button', { name: copy[locale].demoTabs[2], exact: true }).click();
      assert.ok((await page.locator('#demo').innerText()).includes('CycloneDX'));
      await page.getByRole('button', { name: copy[locale].demoTabs[3], exact: true }).click();
      assert.ok((await page.locator('#demo').innerText()).includes('approvalRequired'));
      await page.locator('#demo').getByRole('button', { name: copy[locale].copy, exact: true }).first().click();
      await page.waitForFunction(label => [...document.querySelectorAll('[role="status"]')].some(node => node.textContent === label), copy[locale].copied);
      assert.ok((await page.evaluate(() => navigator.clipboard.readText())).includes('approvalRequired'));
      const observedRequests = [];
      const observeRequest = request => observedRequests.push({ url: request.url(), method: request.method() });
      context.on('request', observeRequest);
      const requestStart = serverRequests.length;
      await page.locator('#playground-run').click();
      await page.locator('#playground-status[data-status="passed"]').waitFor({ timeout: 15000 });
      const signatureResult = JSON.parse(await page.locator('#playground-result').innerText());
      assert.equal(signatureResult.original, true);
      assert.equal(signatureResult.tampered, false);
      assert.equal(signatureResult.wrongKey, false);
      assert.equal(signatureResult.nonExtractable, true);
      await page.locator('#playground-suite').selectOption('ecdsa-p256-sha256');
      await page.locator('#playground-run').click();
      await page.locator('#playground-status[data-status="passed"]').waitFor({ timeout: 15000 });
      assert.equal(JSON.parse(await page.locator('#playground-result').innerText()).suite, 'ecdsa-p256-sha256');
      context.off('request', observeRequest);
      const assets = new Set(['/playground/worker.mjs', '/playground/experiment.mjs', '/playground/protocol.mjs', '/playground/bridge.mjs']);
      for (const request of observedRequests) {
        const url = new URL(request.url);
        assert.equal(url.origin, origin);
        assert.ok(assets.has(url.pathname) && !url.search && request.method === 'GET', request.url);
      }
      const workerRequests = serverRequests.slice(requestStart);
      assert.ok(workerRequests.some(request => request.pathname === '/playground/worker.mjs'));
      assert.ok(workerRequests.every(request => assets.has(request.pathname) && request.method === 'GET'), JSON.stringify(workerRequests));
      for (const details of await page.locator('#evidence details summary').all()) await details.click();
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), locale + ' ' + width + ' overflow');
      assert.deepEqual(errors, [], locale + ' ' + width + ' browser errors');
      await context.close();
      console.log(locale + ' ' + width + 'px: hydration, navigation markup, demo, clipboard and layout PASS');
    }
  }
  for (const width of [1440, 360]) {
    const context = await browser.newContext({ viewport: { width, height: 900 } });
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()); });
    await page.goto(origin + '/pt-br/', { waitUntil: 'networkidle' });
    await page.locator('header a[href="/docs/index.html?lang=pt"]').click();
    await page.waitForURL('**/docs/index.html?lang=pt');
    await page.waitForFunction(() => document.querySelector('h1')?.textContent === 'Documentação');
    assert.equal(await page.locator('.language-control button[data-language="pt"]').getAttribute('aria-pressed'),'true');
    await page.screenshot({ path: 'browser-evidence/docs-' + width + '.png', fullPage: true });
    await page.locator('#docs-search').fill('Ed25519');
    await page.locator('#search-results a').first().waitFor({ state: 'visible' });
    assert.ok(await page.locator('#search-results a').count());
    const href = await page.locator('#search-results a').first().getAttribute('href');
    assert.ok(href.includes('?lang=pt#'));
    await page.locator('#search-results a').first().click();
    await page.waitForFunction(() => Boolean(document.getElementById(decodeURIComponent(location.hash.slice(1)))));
    await page.locator('.language-control button[data-language="en"]').click();
    await page.waitForFunction(() => document.documentElement.lang === 'en' && !location.search.includes('lang='));
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),'docs overflow ' + width);
    await page.goto(origin + '/docs/research.html?lang=es', { waitUntil: 'networkidle' });
    assert.equal(await page.locator('h1').innerText(),'Investigación');
    assert.equal(await page.locator('.language-control button[data-language="es"]').getAttribute('aria-pressed'),'true');
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),'research overflow ' + width);
    assert.deepEqual(errors,[],'docs browser errors ' + width);
    await context.close();
    console.log('Documentation ' + width + 'px: portal navigation, local search, language state, fragments and layout PASS');
  }
  const probeContext = await browser.newContext();
  const probePage = await probeContext.newPage();
  await probePage.goto(origin, { waitUntil: 'networkidle' });
  const response = await probeContext.request.get(origin + '/playground/worker.mjs');
  assert.equal(response.headers()['content-security-policy'], workerHeaders['Content-Security-Policy']);
  const probe = await probePage.evaluate(() => new Promise((resolve, reject) => {
    const worker = new Worker('/__test__/network-worker.mjs', { type: 'module' });
    const timer = setTimeout(() => { worker.terminate(); reject(Error('CSP probe timeout')); }, 5000);
    worker.onmessage = event => { clearTimeout(timer); worker.terminate(); resolve(event.data); };
    worker.onerror = () => { clearTimeout(timer); worker.terminate(); reject(Error('CSP probe failed')); };
    worker.postMessage(null);
  }));
  assert.deepEqual(probe, { blocked: true, evalBlocked: true });
  assert.ok(!serverRequests.some(request => request.pathname === '/__test__/blocked'));
  await probeContext.close();
  console.log('Playground worker CSP: blocked network and dynamic evaluation; local static assets only');
} finally {
  if (browser) await browser.close();
  await new Promise(resolve => server.close(resolve));
}
