import assert from 'node:assert/strict';
import { readdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const [engine, modulePath] = process.argv.slice(2);
assert.ok(['chromium', 'firefox'].includes(engine));
const playwright = await import(pathToFileURL(resolve(modulePath)).href);
const browser = await playwright[engine].launch({ headless: true });
const doc = fileURLToPath(new URL('../doc/', import.meta.url));
try {
  const unsupported = await browser.newPage();
  await unsupported.addInitScript(() => {
    Object.defineProperty(globalThis, 'Translator', { value: undefined, configurable: true });
  });
  for (const name of (await readdir(doc)).filter(name => name.endsWith('.html'))) {
    await unsupported.goto(pathToFileURL(resolve(doc, name)).href);
    assert.equal(await unsupported.locator('.language-control button').count(), 3, name);
    assert.equal(await unsupported.locator('[data-language="pt"]').textContent(), 'Português (Brasil)');
    assert.equal(await unsupported.locator('[data-language="pt"]').getAttribute('lang'), 'pt-BR');
    const original = await unsupported.locator('main h1').textContent();
    await unsupported.locator('[data-language="pt"]').click();
    assert.equal(await unsupported.locator('main h1').getAttribute('lang'), 'pt-BR');
    assert.match(await unsupported.locator('.language-status').textContent(), /Somente a navegação/);
    await unsupported.locator('[data-language="es"]').click();
    assert.match(await unsupported.locator('.language-status').textContent(), /Solo se han traducido/);
    assert.equal(await unsupported.locator('html').getAttribute('lang'), 'en');
    assert.equal(await unsupported.locator('main h1').getAttribute('lang'), 'es');
    assert.equal(await unsupported.locator('.language-summary').isVisible(), true);
    await unsupported.locator('[data-language="en"]').click();
    assert.equal(await unsupported.locator('main h1').textContent(), original);
  }
  await unsupported.close();
  const supported = await browser.newPage();
  await supported.addInitScript(() => {
    Object.defineProperty(globalThis, 'Translator', { configurable: true, value: {
      availability: async () => 'available',
      create: async () => ({
        translate: async value => 'traduzido: ' + value,
        destroy() {}
      })
    } });
  });
  await supported.goto(pathToFileURL(resolve(doc, 'contributing.html')).href);
  const original = await supported.locator('main').textContent();
  const code = await supported.locator('code,pre').allTextContents();
  const links = await supported.locator('a').evaluateAll(nodes => nodes.map(node => node.getAttribute('href')));
  await supported.locator('[data-language="pt"]').click();
  await supported.waitForFunction(() => document.documentElement.lang === 'pt');
  assert.match(await supported.locator('main').textContent(), /traduzido:/);
  assert.deepEqual(await supported.locator('code,pre').allTextContents(), code);
  assert.deepEqual(await supported.locator('a').evaluateAll(nodes => nodes.map(node => node.getAttribute('href'))), links);
  await supported.locator('[data-language="en"]').click();
  assert.equal(await supported.locator('main').textContent(), original);
  await supported.close();
  const failure = await browser.newPage();
  await failure.addInitScript(() => {
    Object.defineProperty(globalThis, 'Translator', { configurable: true, value: {
      availability: async () => 'available',
      create: async () => ({
        translate: async () => { throw new Error('fixture failure'); },
        destroy() {}
      })
    } });
  });
  await failure.goto(pathToFileURL(resolve(doc, 'contributing.html')).href);
  const before = await failure.locator('main p').allTextContents();
  await failure.locator('[data-language="es"]').click();
  await failure.waitForFunction(() => document.querySelector('.language-status').textContent.includes('Solo se han traducido'));
  assert.deepEqual(await failure.locator('main p').allTextContents(), before);
  assert.equal(await failure.locator('html').getAttribute('lang'), 'en');
  console.log(JSON.stringify({ engine, pages: 13, unsupportedFallback: 'passed', mockedTranslation: 'passed', mockedFailure: 'passed', nativeModelQuality: 'not-tested' }));
} finally {
  await browser.close();
}
