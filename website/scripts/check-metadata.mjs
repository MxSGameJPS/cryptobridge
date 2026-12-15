import assert from 'node:assert/strict';
import { test } from 'node:test';
import { landingMetadata, landingUrls } from '../lib/metadata.mjs';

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
  }
});

test('approved origin produces reciprocal alternates without changing indexing policy', () => {
  const origin = 'https://example.invalid';
  const urls = { en: origin + '/', 'pt-BR': origin + '/pt-br/', es: origin + '/es/' };
  assert.deepEqual(landingUrls(origin), urls);
  for (const [locale, language] of locales) {
    const metadata = landingMetadata(locale, text, origin);
    assert.deepEqual(metadata.alternates, { canonical: urls[language], languages: { ...urls, 'x-default': urls.en } });
    assert.equal(metadata.openGraph.url, urls[language]);
    assert.deepEqual(metadata.robots, { index: false, follow: false });
  }
});

test('rejects invalid, preview and credential-bearing origins and unknown locale', () => {
  for (const origin of ['http://example.invalid', 'https://example.invalid/path', 'https://example.invalid/?a=1', 'https://example.invalid/#x', 'https://user:secret@example.invalid', 'https://localhost', 'https://example.invalid:444', 'https://preview.vercel.app', 'not a url']) assert.throws(() => landingUrls(origin), TypeError);
  assert.throws(() => landingMetadata('constructor', text), RangeError);
});
