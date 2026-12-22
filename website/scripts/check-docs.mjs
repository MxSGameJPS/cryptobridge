import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { groups, labels } from '../docs-portal/manifest.mjs';
import { findSections, snippet } from '../docs-portal/search.mjs';

import { indexingEnabled, robotsDirective } from '../lib/site-review.mjs';

const source = new URL('../../doc/', import.meta.url);
const output = new URL('../public/docs/', import.meta.url);
const pages = groups.flatMap(group => group.pages);
const record = JSON.parse(await readFile(new URL('build-record.json',output),'utf8'));
const index = JSON.parse(await readFile(new URL('search-index.json',output),'utf8'));
assert.equal(pages.length, 15);
assert.deepEqual(record.pages.map(item => item.page),pages);
assert.equal(record.sections,index.length);
const html = new Map();
const original = new Map();
for (const page of pages) {
  const raw = await readFile(new URL(page + '.html',source),'utf8');
  const built = await readFile(new URL(page + '.html',output),'utf8');
  const body = raw.match(/<main\s+id="main">([\s\S]*?)<\/main>/i)[1];
  const actual = built.match(/<main\s+id="main" tabindex="-1">([\s\S]*?)<\/main>/i)[1];
  const extracted = actual.slice(actual.indexOf('</div>')+6,actual.indexOf('<div class="page-links"'))
    .replace(/ id="portal-heading-\d+"/g,'')
    .replace(/<div class="table-scroll" tabindex="0" role="region" aria-label="Table">(<table\b[\s\S]*?<\/table>)<\/div>/gi,'$1');
  assert.equal(extracted,body,page + ': canonical body is preserved exactly apart from structural additions');
  assert.equal(createHash('sha256').update(raw).digest('hex'),record.pages.find(item=>item.page===page).sourceSha256);
  assert.equal((built.match(/<h1\b/gi)||[]).length,1);
  assert.ok(built.includes('aria-current="page"'));
  assert.ok(built.includes('href="' + page + '.html" aria-current="page"'));
  assert.ok(built.includes('id="docs-search"'));
  assert.ok(built.includes('Toolkit v0.1.2 / Runtime v0.1.0'));
  assert.ok(built.includes('<meta name="robots" content="' + robotsDirective(indexingEnabled()).replace(/\s/g, '') + '">'));
  assert.ok(built.includes('<main id="main" tabindex="-1">'));
  assert.ok(built.includes('class="toc"'));
  assert.ok(built.indexOf('class="toc"') < built.indexOf('<main id="main"'), page + ': contents navigation precedes article');
  html.set(page,built);
  original.set(page,body);
}
for (const [page,body] of html) {
  const ids = [...body.matchAll(/\bid="([^"]+)"/g)].map(x=>x[1]);
  assert.equal(new Set(ids).size,ids.length,page+': duplicate IDs');
  for (const match of body.matchAll(/href="([^"]+)"/g)) {
    const href = match[1];
    if (/^(?:https?:|\/)/.test(href)) continue;
    const [target,fragment] = href.split('#');
    if (!target && fragment) assert.ok(ids.includes(fragment),page+': '+href);
    else if (target.endsWith('.html')) {
      const other = html.get(target.slice(0,-5));
      assert.ok(other,page+': '+href);
      if (fragment) assert.ok(other.includes('id="'+fragment+'"'),page+': '+href);
    }
  }
}
for (const entry of index) {
  assert.ok(html.get(entry.page)?.includes('id="'+entry.id+'"'));
  assert.ok(entry.heading && entry.text && entry.title);
}
assert.ok(findSections(index,'Ed25519').length);
assert.ok(findSections(index,'CycloneDX').length);
assert.ok(findSections(index,'migração').length);
assert.deepEqual(findSections(index,'zzzzzz-no-such-term-12345'),[]);
assert.deepEqual(findSections(index,''),[]);
assert.ok(snippet('x '.repeat(100)+'Ed25519 test','Ed25519').includes('Ed25519'));
assert.equal(Object.keys(labels).length,pages.length);
assert.ok((await readdir(output)).includes('portal.mjs'));
console.log('15 canonical documents preserved; original links, anchors, index and search: PASS');
