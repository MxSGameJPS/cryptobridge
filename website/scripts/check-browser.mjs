import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdir, readFile } from 'node:fs/promises';
import { resolve, extname, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { copy } from '../content/copy.js';

const { chromium } = await import(pathToFileURL(process.argv[2]).href);
const root = resolve('out');
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.txt': 'text/plain; charset=utf-8', '.svg': 'image/svg+xml', '.json': 'application/json' };
const server = createServer(async (req, res) => {
  try {
    const pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
    const file = resolve(root, '.' + (pathname.endsWith('/') ? pathname + 'index.html' : pathname));
    if (!file.startsWith(root + sep)) { res.writeHead(403).end(); return; }
    const data = await readFile(file);
    res.writeHead(200, { 'Content-Type': types[extname(file)] || 'application/octet-stream' }).end(data);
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
      for (const details of await page.locator('#evidence details summary').all()) await details.click();
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), locale + ' ' + width + ' overflow');
      assert.deepEqual(errors, [], locale + ' ' + width + ' browser errors');
      await context.close();
      console.log(locale + ' ' + width + 'px: hydration, navigation markup, demo, clipboard and layout PASS');
    }
  }
} finally {
  if (browser) await browser.close();
  await new Promise(resolve => server.close(resolve));
}
