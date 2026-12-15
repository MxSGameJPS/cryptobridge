import { readFile, writeFile, rm } from 'node:fs/promises';
import { resolve } from 'node:path';
import { installErrorPage } from '../lib/error-page.mjs';
import { applyLandingPolicy, verifyLandingPolicy, landingPages } from '../lib/static-csp.mjs';

import { reviewOrigin, robotsFile } from '../lib/site-review.mjs';
import { releaseSitemap } from '../lib/release-sitemap.mjs';

const origin = reviewOrigin();
const sitemap = resolve('out', 'sitemap.xml');
await writeFile(resolve('out', 'robots.txt'), robotsFile(), 'utf8');
if (origin) await writeFile(sitemap, releaseSitemap(origin), 'utf8');
else await rm(sitemap, { force: true });

for (const page of landingPages) {
  const path = resolve('out', page);
  const original = await readFile(path, 'utf8');
  const result = applyLandingPolicy(original);
  verifyLandingPolicy(result.html);
  await writeFile(path, result.html, 'utf8');
  console.log(page + ': CSP with ' + result.inlineHashes + ' exact inline script hashes');
}

console.log('Static script-free error pages: ' + (await installErrorPage(resolve('out'))).join(', '));
