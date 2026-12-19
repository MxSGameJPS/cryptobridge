import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdir, readFile, writeFile, mkdir } from 'node:fs/promises';
import { resolve, relative, extname } from 'node:path';
import { landingPages, verifyLandingPolicy } from '../lib/static-csp.mjs';
import { verifyErrorExport } from '../lib/error-page.mjs';
import { verifyShareCard } from '../lib/verify-share-card.mjs';
import { verifyPreviewSharing } from '../lib/preview-sharing-policy.mjs';

import { groups } from '../docs-portal/manifest.mjs';
import { reviewOrigin, verifyOfficialHead, verifyDocumentationHead, verifyReviewSitemap, indexingEnabled, robotsFile, verifyRobotsHead, publicHostingConfig } from '../lib/site-review.mjs';

const origin = reviewOrigin();
const indexing = indexingEnabled();
const privateConfig = JSON.parse(await readFile(new URL('../vercel.json', import.meta.url), 'utf8'));
const releaseConfig = JSON.parse(await readFile(new URL('../vercel.public.json', import.meta.url), 'utf8'));
assert.deepEqual(releaseConfig, publicHostingConfig(privateConfig), 'Unexpected public hosting policy');
const root = resolve('out');
const errorPages = await verifyErrorExport(root);
const shareImage = verifyShareCard(await readFile(resolve(root, 'share-card.png')));
const files = [];
async function walk(directory) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = resolve(directory, entry.name);
    if (entry.isDirectory()) await walk(path);
    else {
      assert.ok(entry.isFile(), 'Unexpected non-file export: ' + path);
      const bytes = await readFile(path);
      files.push({ path: relative(root, path).replaceAll('\\', '/'), bytes: bytes.length });
    }
  }
}
await walk(root);
const totalBytes = files.reduce((sum, file) => sum + file.bytes, 0);
const exportBudget = 2 * 1024 * 1024;
assert.ok(totalBytes <= exportBudget, 'Static export exceeds 2 MiB uncompressed budget');
const byExtension = {};
for (const file of files) {
  const ext = extname(file.path) || '(none)';
  byExtension[ext] = (byExtension[ext] || 0) + file.bytes;
}
const worker = await readFile(resolve(root, 'playground/worker.mjs'));
const record = JSON.parse(await readFile(resolve(root, 'playground/build-record.json'), 'utf8'));
assert.equal(worker.length, record.workerBytes);
assert.equal(createHash('sha256').update(worker).digest('hex'), record.workerSha256);
assert.ok(worker.length <= 24 * 1024, 'Worker exceeds 24 KiB');
assert.ok(!files.some(file => file.path.includes('__diagnostic-worker') || file.path.split('/').includes('__test__')), 'CI-only diagnostics must not be exported');
const robots = await readFile(resolve(root, 'robots.txt'), 'utf8');
assert.equal(robots, robotsFile(), 'Crawler policy changed');
const sitemaps = files.filter(file => /(?:^|\/)sitemap[^/]*\.xml$/i.test(file.path)).map(file => file.path);
assert.deepEqual(sitemaps, origin ? ['sitemap.xml'] : [], 'Unexpected sitemap export');
if (origin) verifyReviewSitemap(await readFile(resolve(root, 'sitemap.xml'), 'utf8'), origin);
for (const page of groups.flatMap(group => group.pages)) {
  const html = await readFile(resolve(root, 'docs', page + '.html'), 'utf8');
  verifyDocumentationHead(html.slice(0, html.indexOf('</head>')), page, origin, indexing);
}
const ogLocales = ['en_US', 'pt_BR', 'es_ES'];
const landingCsp = [];
for (const page of landingPages) {
  const html = await readFile(resolve(root, page), 'utf8');
  const head = html.slice(0, html.indexOf('</head>'));
  verifyRobotsHead(head, indexing);
  if (origin) verifyOfficialHead(head, ['en', 'pt-BR', 'es'][landingPages.indexOf(page)]);
  else verifyPreviewSharing(head);
  for (const property of ['title', 'description', 'site_name', 'type']) {
    assert.ok(head.includes('property="og:' + property + '"'), page + ': missing Open Graph ' + property);
  }
  const locale = ogLocales[landingPages.indexOf(page)];
  assert.ok(head.includes('property="og:locale" content="' + locale + '"'), page);
  for (const alternate of ogLocales.filter(value => value !== locale)) assert.ok(head.includes('property="og:locale:alternate" content="' + alternate + '"'), page);
  for (const [kind, slug] of [['baseline', 'baseline-3'], ['passing', 'passing'], ['silver', 'silver']]) {
    assert.equal((html.match(new RegExp('data-recognition="openssf-' + kind + '"', 'g')) || []).length, 1, page + ': ' + kind + ' recognition link');
    assert.ok(html.includes('href="https://www.bestpractices.dev/en/projects/18199/' + slug + '"'), page + ': ' + kind + ' source');
  }
  assert.doesNotMatch(html, /<img\b[^>]*src="https:\/\/www\.bestpractices\.dev/);
  const result = verifyLandingPolicy(html);
  landingCsp.push({ page, inlineHashes: result.inlineHashes });
}
const report = { mode: indexing ? 'public-release' : origin ? 'official-review' : 'private', errorPages, shareImage, landingCsp, fileCount: files.length, totalBytes, exportBudget, byExtension, workerBytes: worker.length, workerSha256: record.workerSha256, largest: files.sort((a,b) => b.bytes - a.bytes || a.path.localeCompare(b.path)).slice(0, 10) };
await mkdir('browser-evidence', { recursive: true });
await writeFile('browser-evidence/static-size.json', JSON.stringify(report, null, 2) + '\n');
console.log('Static export inventory:', JSON.stringify(report));
