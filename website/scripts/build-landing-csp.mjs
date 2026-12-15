import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { installErrorPage } from '../lib/error-page.mjs';
import { applyLandingPolicy, verifyLandingPolicy, landingPages } from '../lib/static-csp.mjs';

for (const page of landingPages) {
  const path = resolve('out', page);
  const original = await readFile(path, 'utf8');
  const result = applyLandingPolicy(original);
  verifyLandingPolicy(result.html);
  await writeFile(path, result.html, 'utf8');
  console.log(page + ': CSP with ' + result.inlineHashes + ' exact inline script hashes');
}

console.log('Static script-free error pages: ' + (await installErrorPage(resolve('out'))).join(', '));
