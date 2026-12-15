import { groups } from '../docs-portal/manifest.mjs';
import { landingUrls } from './metadata.mjs';

export function releaseSitemap(origin) {
  const landings = landingUrls(origin);
  if (!landings) throw new TypeError('An explicit approved release origin is required');
  const pages = groups.flatMap(group => group.pages);
  if (new Set(pages).size !== pages.length || pages.some(page => !/^[a-z0-9-]+$/.test(page))) {
    throw new TypeError('Unexpected canonical documentation manifest');
  }
  const urls = [...Object.values(landings), ...pages.map(page => new URL('/docs/' + page + '.html', landings.en).href)];
  return '<?xml version="1.0" encoding="UTF-8"?>\n' +
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
    urls.map(url => '  <url><loc>' + url + '</loc></url>').join('\n') +
    '\n</urlset>\n';
}
