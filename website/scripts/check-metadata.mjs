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
  const origin = 'https://cryptobridge001.vercel.app';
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
  for (const origin of ['http://example.invalid', 'https://example.invalid/path', 'https://example.invalid/?a=1', 'https://example.invalid/#x', 'https://user:secret@example.invalid', 'https://localhost', 'https://example.invalid:444', 'https://preview.vercel.app', 'https://cryptobridge-eight.vercel.app', 'https://cryptobridge-krd0dfqry-saulo-pavanellos-projects.vercel.app', 'https://cryptobridge001.vercel.app.evil.invalid', 'https://cryptobridge001.vercel.app@evil.invalid', 'https://user@cryptobridge001.vercel.app', 'https://cryptobridge001.vercel.app:443', 'https://cryptobridge001.vercel.app/path', 'https://cryptobridge001.vercel.app/?x=1', 'https://cryptobridge001.vercel.app/#x', 'https://example.invalid', 'http://cryptobridge001.vercel.app', 'not a url']) assert.throws(() => landingUrls(origin), TypeError);
  assert.throws(() => landingMetadata('constructor', text), RangeError);
});

test('tracked PNG matches the dimensions, digest and size contract', async () => {
  const bytes = await readFile(new URL('../public/share-card.png', import.meta.url));
  assert.deepEqual(verifyShareCard(bytes), { width: 1200, height: 630, bytes: 24492, sha256: shareCard.sha256 });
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
  const origin = 'https://cryptobridge001.vercel.app';
  const xml = releaseSitemap(origin);
  assert.equal(xml, releaseSitemap(origin + '/'));
  assert.ok(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'));
  assert.ok(xml.endsWith('</urlset>\n'));
  const expected = ['/', '/pt-br/', '/es/', '/docs/index.html', '/docs/getting-started.html', '/docs/architecture.html', '/docs/compatibility.html', '/docs/runtime.html', '/docs/agents.html', '/docs/mcp-setup.html', '/docs/security.html', '/docs/research.html', '/docs/external-evaluations.html', '/docs/phase-1-readiness.html', '/docs/roadmap.html', '/docs/contributing.html'];
  const actual = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map(match => match[1]);
  assert.deepEqual(actual, expected.map(path => origin + path));
  assert.equal(new Set(actual).size, 16);
  for (const invalid of [undefined, null, 'https://example.invalid', 'https://cryptobridge-eight.vercel.app', origin + '/?lang=pt']) {
    assert.throws(() => releaseSitemap(invalid), TypeError);
  }
});
