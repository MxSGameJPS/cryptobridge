import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile } from 'node:fs/promises';
import { shareCard } from '../lib/share-card.mjs';
import { verifyShareCard } from '../lib/verify-share-card.mjs';
import { verifyPreviewSharing } from '../lib/preview-sharing-policy.mjs';
import { landingMetadata, landingUrls, officialOrigin } from '../lib/metadata.mjs';
import { releaseSitemap } from '../lib/release-sitemap.mjs';

const text = { title: 'Fixture', description: 'Synthetic description' };
const locales = [['en', 'en', 'en_US'], ['pt-br', 'pt-BR', 'pt_BR'], ['es', 'es', 'es_ES']];

test('all preview routes stay noindex and omit unapproved absolute URLs', () => {
  assert.equal(landingUrls(), null);
  for (const [locale, , og] of locales) {
    const metadata = landingMetadata(locale, text);
    assert.deepEqual(metadata.robots, { index: false, follow: false });
    assert.equal(metadata.openGraph.locale, og);
    assert.deepEqual(metadata.openGraph.alternateLocale, locales.map(item => item[2]).filter(value => value !== og));
    assert.ok(!Object.hasOwn(metadata, 'alternates'));
    assert.ok(!Object.hasOwn(metadata.openGraph, 'url'));
    assert.ok(!Object.hasOwn(metadata.openGraph, 'images'));
    assert.ok(!Object.hasOwn(metadata, 'twitter'));
  }
});

test('approved origin produces reciprocal alternates without changing indexing policy', () => {
  const origin = 'https://cryptobridge.software';
  assert.equal(officialOrigin, origin);
  assert.deepEqual(landingUrls(origin + '/'), landingUrls(origin));
  const urls = { en: origin + '/', 'pt-BR': origin + '/pt-br/', es: origin + '/es/' };
  assert.deepEqual(landingUrls(origin), urls);
  for (const [locale, language] of locales) {
    const metadata = landingMetadata(locale, text, origin);
    assert.deepEqual(metadata.alternates, { canonical: urls[language], languages: { ...urls, 'x-default': urls.en } });
    assert.equal(metadata.openGraph.url, urls[language]);
    const image = { url: origin + shareCard.path, width: 1200, height: 630, type: 'image/png', alt: shareCard.alt };
    assert.deepEqual(metadata.openGraph.images, [image]);
    assert.deepEqual(metadata.twitter, { card: 'summary_large_image', title: metadata.title, description: metadata.description, images: [{ url: image.url, alt: image.alt }] });
    assert.deepEqual(metadata.robots, { index: false, follow: false });
  }
});

test('rejects invalid, preview and credential-bearing origins and unknown locale', () => {
  for (const origin of ['https://cryptobridge001.vercel.app', 'https://cryptobridge.software.evil.invalid', 'https://cryptobridge.software@evil.invalid', 'https://user@cryptobridge.software', 'https://cryptobridge.software:443', 'https://cryptobridge.software/path', 'https://cryptobridge.software/?x=1', 'https://cryptobridge.software/#x', 'http://cryptobridge.software', 'https://www.cryptobridge.software', 'http://example.invalid', 'https://example.invalid/path', 'https://example.invalid/?a=1', 'https://example.invalid/#x', 'https://user:secret@example.invalid', 'https://localhost', 'https://example.invalid:444', 'https://preview.vercel.app', 'https://cryptobridge-eight.vercel.app', 'https://cryptobridge-krd0dfqry-saulo-pavanellos-projects.vercel.app', 'https://cryptobridge001.vercel.app.evil.invalid', 'https://cryptobridge001.vercel.app@evil.invalid', 'https://user@cryptobridge001.vercel.app', 'https://cryptobridge001.vercel.app:443', 'https://cryptobridge001.vercel.app/path', 'https://cryptobridge001.vercel.app/?x=1', 'https://cryptobridge001.vercel.app/#x', 'https://example.invalid', 'http://cryptobridge001.vercel.app', 'not a url']) assert.throws(() => landingUrls(origin), TypeError);
  assert.throws(() => landingMetadata('constructor', text), RangeError);
});

test('tracked PNG matches the dimensions, digest and size contract', async () => {
  const bytes = await readFile(new URL('../public/share-card.png', import.meta.url));
  assert.deepEqual(verifyShareCard(bytes), { width: 1200, height: 630, bytes: 24525, sha256: shareCard.sha256 });
  const changed = Buffer.from(bytes);
  changed[changed.length - 1] ^= 1;
  assert.throws(() => verifyShareCard(changed), /digest/);
  assert.throws(() => verifyShareCard(bytes.subarray(0, 20)), /size/);
  const wrongWidth = Buffer.from(bytes);
  wrongWidth.writeUInt32BE(1199, 16);
  assert.throws(() => verifyShareCard(wrongWidth), /width/);
  assert.throws(() => verifyShareCard(Buffer.alloc(shareCard.maxBytes + 1)), /size/);
});

test('preview accepts framework text-only Twitter metadata but denies image and origin metadata', () => {
  const summary = '<meta name="twitter:card" content="summary"/><meta name="twitter:title" content="CryptoBridge"/><meta name="twitter:description" content="Research Preview"/>';
  assert.doesNotThrow(() => verifyPreviewSharing(summary));
  assert.doesNotThrow(() => verifyPreviewSharing(''));
  for (const tag of [
    '<meta name="twitter:image" content="https://example.invalid/card.png"/>',
    '<meta name="twitter:image:alt" content="Card"/>',
    '<meta name="twitter:card" content="summary_large_image"/>',
    '<meta property="twitter:image" content="https://example.invalid/card.png"/>',
    '<meta name="TWITTER:site" content="@example"/>',
    '<meta property="og:image" content="https://example.invalid/card.png"/>',
    '<meta property="og:image:width" content="1200"/>',
    '<meta property="og:url" content="https://example.invalid/"/>',
    '<link rel="canonical" href="https://example.invalid/"/>',
    '<link rel="alternate" hreflang="en" href="https://example.invalid/"/>'
  ]) assert.throws(() => verifyPreviewSharing(tag), undefined, tag);
  assert.throws(() => verifyPreviewSharing(summary + '<meta name="twitter:title" content="Duplicate"/>'), /Unexpected preview Twitter/);
});

test('release sitemap preparation is explicit, canonical and limited to the approved host', () => {
  const origin = 'https://cryptobridge.software';
  const xml = releaseSitemap(origin);
  assert.equal(xml, releaseSitemap(origin + '/'));
  assert.ok(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'));
  assert.ok(xml.endsWith('</urlset>\n'));
  const expected = ['/', '/pt-br/', '/es/', '/docs/index.html', '/docs/getting-started.html', '/docs/architecture.html', '/docs/compatibility.html', '/docs/runtime.html', '/docs/agents.html', '/docs/mcp-setup.html', '/docs/security.html', '/docs/openssf-supply-chain.html', '/docs/research.html', '/docs/external-evaluations.html', '/docs/openssf-compliance.html', '/docs/phase-1-readiness.html', '/docs/roadmap.html', '/docs/contributing.html'];
  const actual = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map(match => match[1]);
  assert.deepEqual(actual, expected.map(path => origin + path));
  assert.equal(new Set(actual).size, 18);
  for (const invalid of [undefined, null, 'https://example.invalid', 'https://cryptobridge-eight.vercel.app', origin + '/?lang=pt']) {
    assert.throws(() => releaseSitemap(invalid), TypeError);
  }
});

test('website mode is fail-closed and review keeps all indexing prohibitions', async () => {
  const { reviewOrigin, documentationCanonical, verifyDocumentationHead, verifyOfficialHead, verifyReviewSitemap } = await import('../lib/site-review.mjs');
  assert.equal(reviewOrigin('private'), null);
  assert.equal(reviewOrigin('official-review'), officialOrigin);
  for (const mode of ['', 'public', 'production', 'preview', 'https://cryptobridge.software', 'https://cryptobridge001.vercel.app']) {
    assert.throws(() => reviewOrigin(mode), TypeError);
  }
  const robots = '<meta name="robots" content="noindex,nofollow">';
  const doc = documentationCanonical('index', officialOrigin);
  assert.equal(documentationCanonical('index', null), '');
  verifyDocumentationHead(robots + doc, 'index', officialOrigin);
  verifyDocumentationHead(robots, 'index', null);
  assert.throws(() => documentationCanonical('../escape', officialOrigin), RangeError);
  assert.throws(() => verifyDocumentationHead(robots + doc, 'index', null));
  assert.throws(() => verifyDocumentationHead(doc, 'index', officialOrigin));
  assert.throws(() => verifyDocumentationHead(robots + doc + doc, 'index', officialOrigin));
  const metadata = landingMetadata('en', text, officialOrigin);
  const meta = (property, value) => '<meta property="' + property + '" content="' + value + '">';
  const image = metadata.openGraph.images[0];
  const head = '<link rel="canonical" href="' + metadata.alternates.canonical + '">' +
    Object.entries(metadata.alternates.languages).map(([lang, url]) => '<link rel="alternate" hrefLang="' + lang + '" href="' + url + '">').join('') +
    Object.entries({ 'og:url': metadata.openGraph.url, 'og:image': image.url, 'og:image:width': image.width,
      'og:image:height': image.height, 'og:image:type': image.type, 'og:image:alt': image.alt,
      'twitter:card': metadata.twitter.card, 'twitter:image': image.url, 'twitter:image:alt': image.alt,
      'twitter:title': metadata.title, 'twitter:description': metadata.description }).map(([key, value]) => meta(key, value)).join('');
  verifyOfficialHead(head, 'en');
  assert.throws(() => verifyOfficialHead(head, 'es'));
  assert.throws(() => verifyOfficialHead(head.replace(image.url, 'https://example.invalid/card.png'), 'en'));
  assert.throws(() => verifyOfficialHead(head + meta('og:url', metadata.openGraph.url), 'en'));
  const sitemap = releaseSitemap(officialOrigin);
  verifyReviewSitemap(sitemap, officialOrigin);
  assert.throws(() => verifyReviewSitemap(sitemap.replace(officialOrigin, 'https://example.invalid'), officialOrigin));
});

test('public indexing requires explicit mode and exact approved origin', async () => {
  const { reviewOrigin, indexingEnabled, robotsFile, verifyRobotsHead, verifyDocumentationHead, documentationCanonical, publicHostingConfig } = await import('../lib/site-review.mjs');
  for (const mode of ['private', 'official-review']) {
    assert.equal(indexingEnabled(mode), false);
    assert.equal(robotsFile(mode), 'User-agent: *\nDisallow: /\n');
  }
  assert.equal(reviewOrigin('public-release'), officialOrigin);
  assert.equal(indexingEnabled('public-release'), true);
  assert.equal(robotsFile('public-release'), 'User-agent: *\nAllow: /\nSitemap: ' + officialOrigin + '/sitemap.xml\n');
  for (const [locale] of locales) assert.deepEqual(landingMetadata(locale, text, officialOrigin, true).robots, { index: true, follow: true });
  assert.throws(() => landingMetadata('en', text, null, true));
  assert.throws(() => landingMetadata('en', text, officialOrigin, 'true'));
  const head = '<meta name="robots" content="index,follow">';
  verifyRobotsHead(head, true);
  assert.throws(() => verifyRobotsHead(head, false));
  assert.throws(() => verifyRobotsHead(head + head, true));
  verifyDocumentationHead(head + documentationCanonical('index', officialOrigin), 'index', officialOrigin, true);
  const privateConfig = JSON.parse(await readFile(new URL('../vercel.json', import.meta.url), 'utf8'));
  const releaseConfig = JSON.parse(await readFile(new URL('../vercel.public.json', import.meta.url), 'utf8'));
  assert.deepEqual(releaseConfig, publicHostingConfig(privateConfig));
  const condition = releaseConfig.headers.find(rule => rule.missing).missing[0];
  const host = new RegExp('^(?:' + condition.value + ')$');
  assert.ok(host.test('cryptobridge.software'));
  for (const other of ['cryptobridge001.vercel.app', 'www.cryptobridge.software', 'cryptobridgeXsoftware', 'cryptobridge.software.evil.invalid', 'cryptobridge-eight.vercel.app', 'cryptobridge001Xvercel.app', 'cryptobridge001.vercel.app.evil.invalid', 'preview.vercel.app']) assert.ok(!host.test(other));
});
