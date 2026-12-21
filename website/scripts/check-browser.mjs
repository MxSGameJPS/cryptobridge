import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createPublicKey, verify } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve, dirname, extname, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { copy } from '../content/copy.js';
import { recognition } from '../content/evidence.js';
import { browserReferenceIdentity } from '../../reference/browser/identity.js';
import { errorPolicy } from '../lib/error-page.mjs';

const engine = process.argv[3] ?? 'chromium';
assert.ok(['chromium', 'firefox', 'webkit'].includes(engine), 'Unknown browser engine');
const browserType = (await import(pathToFileURL(process.argv[2]).href))[engine];
const browserPackage = dirname(resolve(process.argv[2]));
const reference = browserReferenceIdentity(engine,
  JSON.parse(await readFile(resolve(browserPackage, 'package.json'), 'utf8')),
  JSON.parse(await readFile(resolve(browserPackage, 'browsers.json'), 'utf8')));
const evidenceDir = 'browser-evidence/' + engine;
const evidence = { engine, ...reference, version: null, cases: [], workerPolicy: null, screenshots: engine === 'webkit' ? 'omitted: avoid screenshot synchronization style injection on WebKit' : 'enabled' };
const root = resolve('out');
import { indexingEnabled } from '../lib/site-review.mjs';
const indexing = indexingEnabled();
const deployment = JSON.parse(await readFile(new URL(indexing ? '../vercel.public.json' : '../vercel.json', import.meta.url), 'utf8'));
const headerMap = source => Object.fromEntries(deployment.headers.find(rule => rule.source === source).headers.map(({ key, value }) => [key, value]));
const commonHeaders = headerMap('/(.*)');
const workerHeaders = headerMap('/playground/worker.mjs');
const docsHeaders = headerMap('/docs/(.*)');
assert.match(docsHeaders['Content-Security-Policy'], /connect-src 'self'/);
assert.doesNotMatch(docsHeaders['Content-Security-Policy'], /unsafe-inline|unsafe-eval/);
assert.match(workerHeaders['Content-Security-Policy'], /connect-src 'none'/);
const serverRequests = [];
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.txt': 'text/plain; charset=utf-8', '.svg': 'image/svg+xml', '.json': 'application/json' };
const server = createServer(async (req, res) => {
  try {
    const pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
    serverRequests.push({ pathname, method: req.method });
    if (pathname === '/docs/__test__/policy.html') {
      res.writeHead(200, { ...commonHeaders, ...docsHeaders, 'Content-Type': types['.html'] });
      res.end('<!doctype html><html lang="en"><head><title>CSP reference</title></head><body><script src="policy.js"></script></body></html>');
      return;
    }
    if (pathname === '/docs/__test__/policy.js') {
      res.writeHead(200, { ...commonHeaders, ...docsHeaders, 'Content-Type': types['.js'] });
      res.end(`(async () => {
        const violations = [];
        document.addEventListener('securitypolicyviolation', event => violations.push(event.effectiveDirective));
        const inline = document.createElement('script');
        inline.textContent = 'window.__inlineRan = true';
        document.body.append(inline);
        let evalBlocked = false;
        try { new Function('return 1')(); } catch { evalBlocked = true; }
        const local = await fetch('/docs/build-record.json');
        const indexAllowed = local.ok && Array.isArray((await local.json()).pages);
        let externalBlocked = false;
        try { await fetch('http://localhost:' + location.port + '/__test__/docs-blocked'); } catch { externalBlocked = true; }
        window.__docsPolicy = { inlineBlocked: window.__inlineRan !== true, evalBlocked, indexAllowed, externalBlocked, violations };
      })().catch(() => { window.__docsPolicy = { probeFailed: true }; });`);
      return;
    }
    if (pathname === '/playground/__diagnostic-worker.mjs') {
      const data = await readFile(resolve(root, 'playground/worker.mjs'));
      res.writeHead(200, { ...commonHeaders, 'Content-Type': types['.mjs'] }).end(data);
      return;
    }
    if (pathname === '/__test__/network-worker.mjs') {
      res.writeHead(200, { ...commonHeaders, ...workerHeaders, 'Content-Type': types['.mjs'] });
      res.end("self.onmessage = async () => { let blocked = false; let evalBlocked = false; try { await fetch('/__test__/blocked'); } catch { blocked = true; } try { new Function('return 1')(); } catch { evalBlocked = true; } self.postMessage({ blocked, evalBlocked }); };");
      return;
    }
    const file = resolve(root, '.' + (pathname.endsWith('/') ? pathname + 'index.html' : pathname));
    if (!file.startsWith(root + sep)) { res.writeHead(403).end(); return; }
    const data = await readFile(file);
    res.writeHead(200, { ...commonHeaders, ...(pathname === '/playground/worker.mjs' ? workerHeaders : {}), ...(pathname.startsWith('/docs/') ? docsHeaders : {}), 'Content-Type': types[extname(file)] || 'application/octet-stream' }).end(data);
  } catch (error) {
    if (!['ENOENT', 'ENOTDIR', 'EISDIR'].includes(error.code)) { res.writeHead(500).end(); return; }
    try {
      const html = await readFile(resolve(root, '404.html'));
      res.writeHead(404, { ...commonHeaders, 'Content-Type': types['.html'] }).end(html);
    } catch { res.writeHead(500).end(); }
  }
});
await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
const origin = 'http://127.0.0.1:' + server.address().port;
async function diagnose(page) {
  return page.evaluate(async () => {
    const summarize = value => ({ status: value?.status ?? 'unknown', stage: value?.stage ?? null, error: value?.error ?? null });
    function runWorker(path, request) {
      return new Promise(resolve => {
        let worker;
        let timer;
        function finish(value) {
          clearTimeout(timer);
          worker?.terminate();
          resolve(value);
        }
        try {
          worker = new Worker(path, { type: 'module' });
          timer = setTimeout(() => finish({ status: 'timeout' }), 11000);
          worker.onmessage = event => finish(summarize(event.data));
          worker.onerror = event => { event.preventDefault(); finish({ status: 'worker-error', error: String(event.message ?? '').slice(0, 240) }); };
          worker.onmessageerror = () => finish({ status: 'message-error' });
          worker.postMessage(request);
        } catch (error) {
          finish({ status: 'construction-error', error: String(error.name).slice(0, 80) });
        }
      });
    }
    async function runWindow(request) {
      let timer;
      try {
        return await Promise.race([
          import('/playground/experiment.mjs').then(module => module.runExperiment(request)).then(summarize),
          new Promise(resolve => { timer = setTimeout(() => resolve({ status: 'timeout' }), 11000); })
        ]);
      } catch (error) {
        return { status: 'window-error', error: String(error.name).slice(0, 80) };
      } finally {
        clearTimeout(timer);
      }
    }
    const results = [];
    for (const suite of ['ed25519', 'ecdsa-p256-sha256']) {
      const request = { experiment: 'signature', suite };
      const [protectedWorker, diagnosticWorker, windowReference] = await Promise.all([
        runWorker('/playground/worker.mjs', request),
        runWorker('/playground/__diagnostic-worker.mjs', request),
        runWindow(request)
      ]);
      results.push({ suite, protectedWorker, diagnosticWorker, windowReference });
    }
    return { secureContext: isSecureContext, subtle: Boolean(globalThis.crypto?.subtle), results };
  });
}
let browser;
try {
  browser = await browserType.launch({ headless: true });
  evidence.version = browser.version();
  await mkdir(evidenceDir, { recursive: true });
  for (const [locale, path, lang] of [['en','/','en'],['pt-br','/pt-br/','pt-BR'],['es','/es/','es']]) {
    for (const width of [1440, 360]) {
      const context = await browser.newContext({ viewport: { width, height: 900 }, ...(engine === 'chromium' ? { permissions: ['clipboard-read', 'clipboard-write'] } : {}) });
      const page = await context.newPage();
      const errors = [];
      page.on('pageerror', error => errors.push(error.message));
      page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()); });
      await page.goto(origin + path, { waitUntil: 'networkidle' });
      assert.equal(await page.locator('html').getAttribute('lang'), lang);
      assert.equal(await page.locator('html').getAttribute('translate'), 'no');
      assert.equal(await page.locator('meta[name="google"]').getAttribute('content'), 'notranslate');
      const landingPolicy = await page.locator('meta[data-cb-csp="1"]').getAttribute('content');
      assert.match(landingPolicy, /script-src 'self' 'sha256-/);
      assert.doesNotMatch(landingPolicy, /unsafe-inline|unsafe-eval/);
      assert.equal(await page.locator('h1').innerText(), copy[locale].title);
      assert.equal(await page.locator('h1').count(), 1);
      const recognitionLink = page.locator('[data-recognition="openssf-baseline"]');
      assert.equal(await recognitionLink.count(), 1);
      assert.equal(await recognitionLink.getAttribute('href'), recognition.url);
      assert.equal(await recognitionLink.getAttribute('referrerpolicy'), 'no-referrer');
      assert.ok(await recognitionLink.isVisible());
      assert.equal(await recognitionLink.locator('strong').innerText(), recognition.label);
      assert.equal(await recognitionLink.locator('small').innerText(), copy[locale].recognitionAction);
      const passingLink = page.locator('[data-recognition="openssf-passing"]');
      assert.equal(await passingLink.count(), 1);
      assert.equal(await passingLink.getAttribute('href'), recognition.passingUrl);
      assert.equal(await passingLink.getAttribute('referrerpolicy'), 'no-referrer');
      assert.ok(await passingLink.isVisible());
      assert.equal(await passingLink.locator('strong').innerText(), recognition.passingLabel);
      const silverLink = page.locator('[data-recognition="openssf-silver"]');
      assert.equal(await silverLink.count(), 1);
      assert.equal(await silverLink.getAttribute('href'), recognition.silverUrl);
      assert.equal(await silverLink.getAttribute('referrerpolicy'), 'no-referrer');
      assert.ok(await silverLink.isVisible());
      assert.equal(await silverLink.locator('strong').innerText(), copy[locale].silverLabel);
      assert.equal(await silverLink.locator('small').innerText(), copy[locale].silverAction + ' ↗');
      assert.equal(await page.locator('main').count(), 1);
      assert.equal(await page.locator('main').getAttribute('tabindex'), '-1');
      const robots = (await page.locator('meta[name="robots"]').getAttribute('content')).split(',').map(value => value.trim());
      assert.deepEqual(robots, indexing ? ['index', 'follow'] : ['noindex', 'nofollow']);
      assert.equal(await page.locator('a[hreflang="pt-BR"]').count(), 1);
      assert.equal(await page.locator('nav a[aria-current="page"]').count(), 1);
      const skip = page.locator('a[href="#main"]').first();
      await skip.focus();
      await page.keyboard.press('Enter');
      await page.waitForFunction(() => document.activeElement?.id === 'main' && location.hash === '#main');
      assert.equal(await page.locator('label[for="playground-suite"]').count(), 1);
      assert.equal(await page.locator('#demo [role="group"]').count(), 1);
      if (engine !== 'webkit') await page.screenshot({ path: evidenceDir + '/' + locale + '-' + width + '.png', fullPage: true, caret: 'initial' });
      const tab = page.getByRole('button', { name: copy[locale].demoTabs[1], exact: true });
      await tab.click();
      await page.waitForFunction(label => [...document.querySelectorAll('button')].some(button => button.textContent === label && button.getAttribute('aria-pressed') === 'true'), copy[locale].demoTabs[1]);
      assert.ok((await page.locator('#demo').innerText()).includes('verify-context'));
      await page.getByRole('button', { name: copy[locale].demoTabs[2], exact: true }).click();
      assert.ok((await page.locator('#demo').innerText()).includes('CycloneDX'));
      await page.getByRole('button', { name: copy[locale].demoTabs[3], exact: true }).click();
      assert.ok((await page.locator('#demo').innerText()).includes('approvalRequired'));
      const codeLabel = await page.locator('#demo pre').first().getAttribute('aria-labelledby');
      assert.ok(codeLabel);
      assert.ok(await page.evaluate(id => Boolean(document.getElementById(id)?.textContent.trim()), codeLabel));
      if (engine === 'chromium') {
        await page.locator('#demo').getByRole('button', { name: copy[locale].copy, exact: true }).first().click();
        await page.waitForFunction(label => [...document.querySelectorAll('[role="status"]')].some(node => node.textContent === label), copy[locale].copied);
        assert.ok((await page.evaluate(() => navigator.clipboard.readText())).includes('approvalRequired'));
      }
      const observedRequests = [];
      const observeRequest = request => observedRequests.push({ url: request.url(), method: request.method() });
      context.on('request', observeRequest);
      const requestStart = serverRequests.length;
      const results = [];
      for (const suite of ['ed25519', 'ecdsa-p256-sha256']) {
        await page.locator('#playground-suite').selectOption(suite);
        await page.locator('#playground-run').click();
        const status = page.locator('#playground-status');
        let terminal;
        try {
          await page.waitForFunction(() => {
            const state = document.querySelector('#playground-status')?.dataset.status;
            return state && !['idle', 'running'].includes(state);
          }, null, { timeout: 15000 });
          terminal = await status.getAttribute('data-status');
        } catch {
          terminal = await status.getAttribute('data-status');
        }
        if (terminal !== 'passed') {
          context.off('request', observeRequest);
          const failure = { engine, version: evidence.version, locale, width, suite, terminal,
            diagnostic: await page.locator('#playground-diagnostic').textContent({ timeout: 500 }).catch(() => null),
            errors: errors.slice(0, 20).map(message => message.slice(0, 400)),
            requests: serverRequests.slice(requestStart, requestStart + 50),
            differential: await diagnose(page) };
          evidence.failure = failure;
          await writeFile(evidenceDir + '/failure.json', JSON.stringify(failure, null, 2) + '\n');
          if (engine !== 'webkit') await page.screenshot({ path: evidenceDir + '/failure.png', fullPage: true, caret: 'initial' });
          console.error(JSON.stringify(failure));
          assert.fail(engine + ' ' + suite + ': terminal status ' + terminal);
        }
        const result = JSON.parse(await page.locator('#playground-result').innerText());
        assert.equal(result.suite, suite);
        assert.equal(result.original, true);
        assert.equal(result.tampered, false);
        assert.equal(result.wrongKey, false);
        assert.equal(result.nonExtractable, true);
        assert.equal(result.provider, 'web-crypto');
        const publicKey = createPublicKey({ key: Buffer.from(result.publicSpki, 'hex'), format: 'der', type: 'spki' });
        const algorithm = suite === 'ed25519' ? null : 'sha256';
        const key = suite === 'ed25519' ? publicKey : { key: publicKey, dsaEncoding: 'ieee-p1363' };
        const signature = Buffer.from(result.signature, 'hex');
        assert.equal(verify(algorithm, Buffer.from(result.fixture), key, signature), true);
        assert.equal(verify(algorithm, Buffer.from(result.fixture + '!'), key, signature), false);
        results.push({ suite, status: 'passed', independentNodeVerification: true });
        if (width === 1440 && locale === 'en') {
          const pending = page.waitForEvent('download');
          await page.locator('#playground-download').click();
          const download = await pending;
          assert.equal(download.suggestedFilename(), 'cryptobridge-signature.json');
          assert.deepEqual(JSON.parse(await readFile(await download.path(), 'utf8')), result);
        }
      }
      evidence.cases.push({ locale, width, results, clipboard: engine === 'chromium' ? 'verified' : 'not-tested', jsonDownload: width === 1440 && locale === 'en' ? 'verified' : 'not-tested' });
      context.off('request', observeRequest);
      const assets = new Set(['/playground/worker.mjs']);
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
      console.log(engine + ' ' + locale + ' ' + width + 'px: hydration, navigation, demo, signatures, layout PASS');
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
    assert.equal(await page.locator('main').getAttribute('tabindex'), '-1');
    const skip = page.locator('a[href="#main"]').first();
    await skip.focus();
    await page.keyboard.press('Enter');
    await page.waitForFunction(() => document.activeElement?.id === 'main' && location.hash === '#main');
    if (engine !== 'webkit') await page.screenshot({ path: evidenceDir + '/docs-' + width + '.png', fullPage: true, caret: 'initial' });
    await page.locator('#docs-search').fill('Ed25519');
    await page.locator('#search-results a').first().waitFor({ state: 'visible' });
    assert.ok(await page.locator('#search-results a').count());
    assert.match(await page.locator('#search-status').innerText(), /^Seções encontradas: \d+$/);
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
  {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    let release;
    const gate = new Promise(done => { release = done; });
    await page.route('**/docs/portal.mjs', async route => { await gate; await route.continue(); });
    await page.goto(origin + '/docs/security.html?lang=pt', { waitUntil: 'commit' });
    await page.locator('.language-control button[data-language="en"]').click();
    release();
    await page.waitForFunction(() => document.documentElement.lang === 'en' && !location.search.includes('lang=') &&
      document.querySelector('[data-doc-page="security"]')?.textContent === 'Security');
    await context.close();
    console.log('Documentation language selection before the portal module loads: PASS');
  }
  evidence.errorPage = [];
  for (const width of [1440, 360]) {
    const context = await browser.newContext({ viewport: { width, height: 900 } });
    const page = await context.newPage();
    const requested = '/__test__/missing-' + width + '/?marker=untrusted-request-marker';
    const response = await page.goto(origin + requested, { waitUntil: 'networkidle' });
    assert.equal(response.status(), 404);
    assert.equal(response.headers()['x-robots-tag'], indexing ? undefined : 'noindex, nofollow');
    assert.equal(await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute('content'), errorPolicy);
    assert.equal(await page.locator('meta[name="robots"]').getAttribute('content'), 'noindex, nofollow');
    assert.equal(await page.locator('h1').innerText(), '404 — Page not found');
    assert.equal(await page.locator('main').count(), 1);
    assert.equal(await page.locator('script').count(), 0);
    assert.equal(await page.locator('main a').count(), 6);
    assert.ok(!(await page.content()).includes('untrusted-request-marker'));
    for (const lang of ['en', 'pt-BR', 'es']) assert.equal(await page.locator('section[lang="' + lang + '"]').count(), 1);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
    assert.equal(await page.evaluate(() => getComputedStyle(document.querySelector('.languages')).display), 'grid');
    const result = await page.evaluate(async () => {
      const inline = document.createElement('script');
      inline.textContent = 'window.__errorPageRan = true';
      document.body.append(inline);
      let fetchBlocked = false;
      try { await fetch('/__test__/404-blocked'); } catch { fetchBlocked = true; }
      return { inlineBlocked: window.__errorPageRan !== true, fetchBlocked };
    });
    assert.deepEqual(result, { inlineBlocked: true, fetchBlocked: true });
    assert.ok(!serverRequests.some(request => request.pathname === '/__test__/404-blocked'));
    const home = page.locator('a[href="/pt-br/"]');
    await home.focus();
    await page.keyboard.press('Enter');
    await page.waitForURL(origin + '/pt-br/');
    evidence.errorPage.push({ width, status: 404, ...result, navigation: true, noOverflow: true });
    await context.close();
  }
  console.log(engine + ' error page: real 404, local stylesheet, three languages, no request reflection, script/network denied, keyboard navigation');
  evidence.accessibility = [];
  const narrow = await browser.newContext({ viewport: { width: 320, height: 900 }, reducedMotion: 'reduce' });
  const narrowPage = await narrow.newPage();
  async function checkControl(selector) {
    const result = await narrowPage.locator(selector).evaluate(node => {
      const css = getComputedStyle(node);
      const luminance = color => {
        const channels = color.match(/\d+(?:\.\d+)?/g).slice(0,3).map(value => Number(value) / 255).map(value => value <= .04045 ? value / 12.92 : ((value + .055) / 1.055) ** 2.4);
        return channels[0] * .2126 + channels[1] * .7152 + channels[2] * .0722;
      };
      const a = luminance(css.borderTopColor), b = luminance(css.backgroundColor);
      const rect = node.getBoundingClientRect();
      return { ratio: (Math.max(a,b) + .05) / (Math.min(a,b) + .05), width: rect.width, height: rect.height };
    });
    assert.ok(result.ratio >= 3, selector + ': control border contrast');
    assert.ok(result.width >= 24 && result.height >= 24, selector + ': target dimensions');
    return result;
  }
  for (const path of ['/', '/pt-br/', '/es/']) {
    await narrowPage.goto(origin + path, { waitUntil: 'networkidle' });
    assert.ok(await narrowPage.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), path + ': 320px reflow');
    const positions = await narrowPage.locator('header nav').evaluateAll(nodes => nodes.map(node => node.getBoundingClientRect().top));
    assert.ok(positions[0] <= positions[1], path + ': navigation reading order');
    const control = await checkControl('#playground-suite');
    const target = await narrowPage.locator('header a[hreflang]').first().boundingBox();
    assert.ok(target.width >= 24 && target.height >= 24);
    const skip = narrowPage.locator('a[href="#main"]').first();
    await skip.focus();
    await narrowPage.keyboard.press('Enter');
    await narrowPage.waitForFunction(() => document.activeElement?.id === 'main');
    evidence.accessibility.push({ path, width: 320, control, keyboardSkip: true });
  }
  await narrowPage.goto(origin + '/docs/index.html?lang=pt', { waitUntil: 'networkidle' });
  await narrowPage.waitForFunction(() => Boolean(document.querySelector('.language-control')));
  assert.ok(await narrowPage.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'documentation 320px reflow');
  const searchControl = await checkControl('#docs-search');
  const order = await narrowPage.evaluate(() => {
    const language = document.querySelector('.language-control');
    const search = document.querySelector('.search-box');
    const toc = document.querySelector('.toc');
    const main = document.querySelector('main');
    return Boolean(language.compareDocumentPosition(search) & Node.DOCUMENT_POSITION_FOLLOWING) &&
      Boolean(toc.compareDocumentPosition(main) & Node.DOCUMENT_POSITION_FOLLOWING) &&
      language.getBoundingClientRect().top <= search.getBoundingClientRect().top &&
      toc.getBoundingClientRect().top <= main.getBoundingClientRect().top;
  });
  assert.equal(order, true, 'documentation reading and visual order');
  evidence.accessibility.push({ path: '/docs/index.html?lang=pt', width: 320, control: searchControl, readingOrder: true });
  await narrow.close();
  console.log(engine + ' accessibility reference: 320px reflow, selected controls, reading order and keyboard skip');
  const docsContext = await browser.newContext();
  const docsPage = await docsContext.newPage();
  const docsRecord = JSON.parse(await readFile(resolve(root, 'docs/build-record.json'), 'utf8'));
  for (const { page } of docsRecord.pages) {
    const response = await docsContext.request.get(origin + '/docs/' + page + '.html?lang=pt');
    assert.ok(response.ok(), 'Document unavailable: ' + page);
    assert.equal(response.headers()['content-security-policy'], docsHeaders['Content-Security-Policy']);
  }
  await docsPage.goto(origin + '/docs/__test__/policy.html');
  await docsPage.waitForFunction(() => window.__docsPolicy !== undefined, null, { timeout: 10000 });
  await docsPage.waitForFunction(() => window.__docsPolicy?.violations?.includes('connect-src'), null, { timeout: 5000 });
  const docsProbe = await docsPage.evaluate(() => window.__docsPolicy);
  assert.equal(docsProbe.inlineBlocked, true);
  assert.equal(docsProbe.evalBlocked, true);
  assert.equal(docsProbe.indexAllowed, true);
  assert.equal(docsProbe.externalBlocked, true);
  assert.ok(docsProbe.violations.some(value => value.startsWith('script-src')));
  assert.ok(!serverRequests.some(request => request.pathname === '/__test__/docs-blocked'));
  evidence.docsPolicy = { ...docsProbe, pages: docsRecord.pages.length };
  await docsContext.close();
  console.log(engine + ' documentation CSP: 15 headers, local index allowed, inline scripts/eval/cross-origin fetch blocked');
  const landingContext = await browser.newContext();
  const landingPage = await landingContext.newPage();
  evidence.landingPolicy = [];
  for (const path of ['/', '/pt-br/', '/es/']) {
    await landingPage.goto(origin + path, { waitUntil: 'networkidle' });
    await landingPage.evaluate(() => {
      const script = document.createElement('script');
      script.src = '/docs/__test__/policy.js';
      document.head.append(script);
    });
    await landingPage.waitForFunction(() => window.__docsPolicy !== undefined, null, { timeout: 10000 });
    await landingPage.waitForFunction(() => window.__docsPolicy?.violations?.includes('connect-src'), null, { timeout: 5000 });
    const result = await landingPage.evaluate(() => window.__docsPolicy);
    assert.equal(result.inlineBlocked, true);
    assert.equal(result.evalBlocked, true);
    assert.equal(result.indexAllowed, true);
    assert.equal(result.externalBlocked, true);
    assert.ok(result.violations.some(value => value.startsWith('script-src')));
    evidence.landingPolicy.push({ path, ...result });
  }
  assert.ok(!serverRequests.some(request => request.pathname === '/__test__/docs-blocked'));
  await landingContext.close();
  console.log(engine + ' landing CSP: all 3 locale routes block unlisted inline scripts/eval/cross-origin fetch');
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
  evidence.workerPolicy = probe;
  await writeFile(evidenceDir + '/report.json', JSON.stringify(evidence, null, 2) + '\n');
  console.log(engine + ' Playground worker CSP: blocked network and dynamic evaluation; local static assets only');
} finally {
  if (browser) {
    await mkdir(evidenceDir, { recursive: true });
    await writeFile(evidenceDir + '/report.json', JSON.stringify(evidence, null, 2) + '\n');
  }
  if (browser) await browser.close();
  await new Promise(resolve => server.close(resolve));
}
