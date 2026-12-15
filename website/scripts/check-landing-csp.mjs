import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { installErrorPage, verifyErrorExport, verifyErrorMarkup } from '../lib/error-page.mjs';
import { applyLandingPolicy, verifyLandingPolicy } from '../lib/static-csp.mjs';

const source = '<!doctype html><html><head><meta charSet="utf-8"/><script src="/_next/static/chunks/app.js"></script></head><body><script>self.__next_f.push([0])</script></body></html>';

test('policy precedes scripts and authorizes exactly the built inline content', () => {
  const result = applyLandingPolicy(source);
  const digest = createHash('sha256').update('self.__next_f.push([0])').digest('base64');
  assert.equal(result.inlineHashes, 1);
  assert.ok(result.policy.includes("'sha256-" + digest + "'"));
  assert.ok(result.html.indexOf('Content-Security-Policy') < result.html.indexOf('<script'));
  assert.doesNotMatch(result.policy, /unsafe-inline|unsafe-eval/);
  assert.deepEqual(verifyLandingPolicy(result.html), { policy: result.policy, inlineHashes: 1 });
  assert.throws(() => verifyLandingPolicy(result.html.replace('push([0])', 'push([1])')));
  assert.throws(() => verifyLandingPolicy(source));
  assert.throws(() => applyLandingPolicy(result.html));
});

test('review external scripts, inline handlers and styles instead of relaxing policy', () => {
  for (const candidate of [
    source.replace('/_next/static/chunks/app.js', 'https://example.invalid/app.js'),
    source.replace('<body>', '<body onclick="alert(1)">'),
    source.replace('<body>', '<body style="color:red">'),
    source.replace('</head>', '<style>body{color:red}</style></head>'),
    source.replace('<body>', '<body><!-- --!><p style="color:red">hidden</p><!-- -->'),
    source.replace('</script></body>', '</script ><script>alert(1)</script x><p onclick="alert(1)">hidden</p><script>1</script></body>')
  ]) assert.throws(() => applyLandingPolicy(candidate));
});

test('static error markup rejects executable content and unexpected navigation', async () => {
  const html = await readFile(new URL('../error-page/404.html', import.meta.url), 'utf8');
  assert.equal(verifyErrorMarkup(html), true);
  for (const candidate of [
    html.replace("<body>", "<body><script>alert(1)</script>"),
    html.replace("<body>", '<body onload="alert(1)">'),
    html.replace("script-src 'none'", "script-src 'self'"),
    html.replace('href="/"', 'href="https://example.invalid/"'),
    html.replace('name="robots" content="noindex, nofollow"', 'name="robots" content="index, follow"')
  ]) assert.throws(() => verifyErrorMarkup(candidate));
});

test('all existing error exports are replaced and later drift fails verification', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cb-error-'));
  try {
    await mkdir(join(root, '404'));
    await writeFile(join(root, '404.html'), 'framework default');
    await writeFile(join(root, '404/index.html'), 'framework default');
    await writeFile(join(root, 'error-page.css'), await readFile(new URL('../public/error-page.css', import.meta.url)));
    assert.deepEqual(await installErrorPage(root), ['404.html', '404/index.html']);
    await writeFile(join(root, '404/index.html'), 'changed');
    await assert.rejects(verifyErrorExport(root));
    await rm(join(root, '404.html'));
    await assert.rejects(installErrorPage(root));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
