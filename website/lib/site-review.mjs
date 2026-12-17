import assert from 'node:assert/strict';
import { officialOrigin, landingUrls } from './metadata.mjs';
import { releaseSitemap } from './release-sitemap.mjs';
import { groups } from '../docs-portal/manifest.mjs';

export function reviewOrigin(mode = process.env.CRYPTOBRIDGE_SITE_MODE) {
  if (mode === undefined || mode === 'private') return null;
  if (mode === 'official-review' || mode === 'public-release') return officialOrigin;
  throw new TypeError('Unknown website mode');
}

export function indexingEnabled(mode = process.env.CRYPTOBRIDGE_SITE_MODE) {
  reviewOrigin(mode);
  return mode === 'public-release';
}

export function robotsFile(mode = process.env.CRYPTOBRIDGE_SITE_MODE) {
  return indexingEnabled(mode)
    ? 'User-agent: *\nAllow: /\nSitemap: ' + officialOrigin + '/sitemap.xml\n'
    : 'User-agent: *\nDisallow: /\n';
}

export function robotsDirective(indexing = false) {
  return indexing ? 'index, follow' : 'noindex, nofollow';
}

export function verifyRobotsHead(head, indexing = false) {
  const values = [...head.matchAll(/<meta\b[^>]*>/gi)].map(match => attributes(match[0])).filter(meta => meta.name === 'robots').map(meta => meta.content?.replace(/\s/g, ''));
  assert.deepEqual(values, [robotsDirective(indexing).replace(/\s/g, '')]);
}

export function publicHostingConfig(privateConfig) {
  const config = structuredClone(privateConfig);
  const common = config.headers.find(rule => rule.source === '/(.*)');
  const robots = common.headers.filter(header => header.key === 'X-Robots-Tag');
  assert.deepEqual(robots, [{ key: 'X-Robots-Tag', value: 'noindex, nofollow' }]);
  common.headers = common.headers.filter(header => header.key !== 'X-Robots-Tag');
  config.headers.push({
    source: '/(.*)',
    missing: [{ type: 'host', value: 'cryptobridge001\\.vercel\\.app' }],
    headers: robots
  });
  return config;
}

export function documentationCanonical(page, origin) {
  if (!landingUrls(origin)) return '';
  if (!groups.some(group => group.pages.includes(page))) throw new RangeError('Unknown documentation page');
  return '<link rel="canonical" href="' + officialOrigin + '/docs/' + page + '.html">';
}

function attributes(tag) {
  return Object.fromEntries([...tag.matchAll(/\s([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)].map(match => [match[1].toLowerCase(), match[2] ?? match[3]]));
}

export function verifyOfficialHead(head, language) {
  const urls = landingUrls(officialOrigin);
  assert.ok(Object.hasOwn(urls, language));
  const links = [...head.matchAll(/<link\b[^>]*>/gi)].map(match => attributes(match[0]));
  const metas = [...head.matchAll(/<meta\b[^>]*>/gi)].map(match => attributes(match[0]));
  const canonical = links.filter(link => link.rel === 'canonical');
  assert.deepEqual(canonical.map(link => link.href), [urls[language]]);
  const alternates = links.filter(link => Object.hasOwn(link, 'hreflang'));
  const expected = { ...urls, 'x-default': urls.en };
  assert.equal(alternates.length, Object.keys(expected).length);
  for (const [lang, url] of Object.entries(expected)) {
    assert.deepEqual(alternates.filter(link => link.hreflang === lang && link.rel === 'alternate').map(link => link.href), [url]);
  }
  const image = officialOrigin + '/share-card.png';
  for (const [key, value] of Object.entries({
    'og:url': urls[language], 'og:image': image, 'og:image:width': '1200',
    'og:image:height': '630', 'og:image:type': 'image/png',
    'twitter:card': 'summary_large_image', 'twitter:image': image
  })) {
    assert.deepEqual(metas.filter(meta => (meta.property ?? meta.name) === key).map(meta => meta.content), [value], key);
  }
  for (const key of ['og:image:alt', 'twitter:image:alt', 'twitter:title', 'twitter:description']) {
    const values = metas.filter(meta => (meta.property ?? meta.name) === key).map(meta => meta.content);
    assert.equal(values.length, 1, key);
    assert.ok(values[0], key);
  }
}

export function verifyDocumentationHead(head, page, origin, indexing = false) {
  const links = [...head.matchAll(/<link\b[^>]*>/gi)].map(match => attributes(match[0]));
  const canonical = links.filter(link => link.rel === 'canonical').map(link => link.href);
  assert.deepEqual(canonical, origin ? [officialOrigin + '/docs/' + page + '.html'] : []);
  assert.ok(!links.some(link => Object.hasOwn(link, 'hreflang')), 'Documentation has one canonical English source');
  verifyRobotsHead(head, indexing);
}

export function verifyReviewSitemap(xml, origin) {
  assert.equal(xml, releaseSitemap(origin));
}
