import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, readdir, readFile, writeFile, copyFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { groups, labels, ui } from '../docs-portal/manifest.mjs';

import { documentationCanonical, reviewOrigin, indexingEnabled, robotsDirective } from '../lib/site-review.mjs';

const origin = reviewOrigin();
const site = fileURLToPath(new URL('../', import.meta.url));
const source = resolve(site, '../doc');
const assets = resolve(site, 'docs-portal');
const output = resolve(site, 'public/docs');
const pages = groups.flatMap(group => group.pages);
const actual = (await readdir(source)).filter(name => name.endsWith('.html')).sort();
assert.deepEqual(actual, pages.map(page => page + '.html').sort(), 'Documentation manifest must cover every canonical HTML page');
await mkdir(output, { recursive: true });

const escape = value => value.replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);
function text(html) {
  return html.replace(/<[^>]*>/g, ' ').replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos|nbsp);/gi, (match, entity) => {
    const names = { amp:'&', lt:'<', gt:'>', quot:'"', apos:"'", nbsp:' ' };
    if (entity[0] !== '#') return names[entity.toLowerCase()] ?? match;
    const number = entity[1].toLowerCase() === 'x' ? parseInt(entity.slice(2), 16) : Number(entity.slice(1));
    return number > 0 && number <= 0x10ffff ? String.fromCodePoint(number) : match;
  }).replace(/\s+/gu, ' ').trim();
}
const label = key => ui[key][0];
const marked = key => '<span data-i18n="' + key + '">' + escape(label(key)) + '</span>';
const repo = 'https://github.com/MxSGameJPS/CryptoBridge';
const brand = '<svg viewBox="0 0 40 30" width="40" height="30" fill="none" aria-hidden="true"><path d="M1 24H39M5 24V15L14 6H26L35 15V24M14 6V24M26 6V24M5 15H35" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg><span>CryptoBridge</span>';
const searchIndex = [];
const records = [];

function renderNav(current) {
  return groups.map(group => '<div class="nav-group"><p data-i18n="' + group.id + '">' + escape(label(group.id)) + '</p>' +
    group.pages.map(page => '<a data-doc-page="' + page + '" href="' + page + '.html"' + (page === current ? ' aria-current="page"' : '') + '>' + escape(labels[page][0]) + '</a>').join('') + '</div>').join('');
}
function extract(raw, page) {
  const matches = [...raw.matchAll(/<main\s+id="main">([\s\S]*?)<\/main>/gi)];
  assert.equal(matches.length, 1, page + ': expected exactly one canonical main');
  const body = matches[0][1];
  assert.doesNotMatch(body, /<(?:script|iframe|object|embed|form|base|style|link|meta)\b|\son[a-z]+\s*=|<[^>]+\sstyle\s*=|(?:href|src)\s*=\s*["']\s*(?:javascript|data):/i, page + ': unexpected executable document markup');
  const used = new Set([...body.matchAll(/\bid="([^"]+)"/g)].map(match => match[1]));
  let serial = 0;
  const headings = [];
  const withIds = body.replace(/<(h[123])\b([^>]*)>([\s\S]*?)<\/\1>/gi, (_, tag, attributes, content) => {
    let id = attributes.match(/\bid="([^"]+)"/)?.[1];
    if (!id) {
      do { id = 'portal-heading-' + (++serial); } while (used.has(id));
      used.add(id);
      attributes += ' id="' + id + '"';
    }
    headings.push({ id, level: Number(tag[1]), heading: text(content) });
    return '<' + tag + attributes + '>' + content + '</' + tag + '>';
  });
  assert.equal(headings.filter(h => h.level === 1).length, 1, page + ': single heading');
  const title = headings.find(h => h.level === 1).heading;
  const blocks = [...withIds.matchAll(/<h[123]\b[^>]*>[\s\S]*?<\/h[123]>/gi)];
  for (let i = 0; i < blocks.length; i++) {
    const heading = headings[i];
    const end = blocks[i + 1]?.index ?? withIds.length;
    searchIndex.push({ page, id: heading.id, title: labels[page].join(' / '), heading: heading.heading, text: text(withIds.slice(blocks[i].index, end)) });
  }
  // Preserve table contents; only add a scroll container. Preservar el contenido de las tablas; solo añadir un contenedor de desplazamiento. Preservar o conteúdo das tabelas; apenas adicionar um contêiner de rolagem.
  const content = withIds.replace(/<table\b[^>]*>/gi, match => '<div class="table-scroll" tabindex="0" role="region" aria-label="Table">' + match).replace(/<\/table>/gi, '</table></div>');
  return { content, headings, title };
}

for (const page of pages) {
  const raw = await readFile(resolve(source, page + '.html'), 'utf8');
  const { content, headings, title } = extract(raw, page);
  const index = pages.indexOf(page);
  const adjacent = (offset, key) => {
    const target = pages[index + offset];
    return target ? '<a data-adjacent="' + target + '" href="' + target + '.html"><small data-i18n="' + key + '">' + escape(label(key)) + '</small><strong>' + escape(labels[target][0]) + '</strong></a>' : '<span></span>';
  };
  const toc = headings.filter(h => h.level > 1).map(h => '<li class="level-' + h.level + '"><a href="#' + escape(h.id) + '">' + escape(h.heading) + '</a></li>').join('');
  const html = '<!doctype html>\n<html lang="en" class="notranslate"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="google" content="notranslate"><meta name="robots" content="' + robotsDirective(indexingEnabled()).replace(/\s/g, '') + '">' + documentationCanonical(page, origin) + '<title>' + escape(title) + ' | CryptoBridge</title><link rel="icon" href="/icon.svg"><link rel="stylesheet" href="portal.css"><script defer src="language.js"></script><script type="module" src="portal.mjs"></script></head><body>' +
    '<a class="skip" href="#main" data-i18n="skip">' + escape(label('skip')) + '</a><div class="topbar" translate="no"><a class="brand" href="/" data-home>' + brand + '</a><div class="toplinks"><a href="/" data-home>' + marked('home') + '</a><a href="index.html">' + marked('docs') + '</a><a href="' + repo + '">GitHub ↗</a></div><span class="version">Toolkit v0.1.2 / Runtime v0.1.0</span></div>' +
    '<div class="portal"><header class="sidebar"><div class="search-box" translate="no"><label for="docs-search" data-i18n="search">' + escape(label('search')) + '</label><input id="docs-search" type="search" autocomplete="off" spellcheck="false" maxlength="160" placeholder="' + escape(label('placeholder')) + '" aria-describedby="search-hint"><p id="search-hint" data-i18n="hint">' + escape(label('hint')) + '</p><div id="search-status" role="status" aria-live="polite"></div><ol id="search-results" hidden></ol></div><details class="navigation" open><summary data-i18n="navigation">' + escape(label('navigation')) + '</summary><nav aria-label="Documentation">' + renderNav(page) + '</nav></details></header>' +
    '<aside class="toc" translate="no"><details open><summary data-i18n="onPage">' + escape(label('onPage')) + '</summary><ol>' + toc + '</ol></details></aside>' +
    '<main id="main" tabindex="-1"><div class="reading-note" translate="no" data-i18n="notice">' + escape(label('notice')) + '</div>' + content + '<div class="page-links" translate="no">' + adjacent(-1,'previous') + adjacent(1,'next') + '</div><p class="source-link" translate="no"><a href="' + repo + '/blob/main/doc/' + page + '.html">' + marked('source') + ' ↗</a></p></main>' +
    '</div><footer translate="no"><span>CryptoBridge · Saulo Pavanello · Apache-2.0</span><span data-i18n="footer">' + escape(label('footer')) + '</span></footer></body></html>\n';
  await writeFile(resolve(output, page + '.html'), html, 'utf8');
  records.push({ page, sourceSha256: createHash('sha256').update(raw).digest('hex'), headings: headings.length });
}

// The existing translation engine remains canonical. The portal adds an opt-in entry state without downloading a model on navigation.
// El motor de traducción existente sigue siendo canónico. El portal añade un estado inicial sin descargar un modelo al navegar.
// O motor de tradução existente permanece canônico. O portal adiciona um estado inicial sem baixar um modelo na navegação.
let language = await readFile(resolve(source, 'language.js'), 'utf8');
function replaceOnce(old, next) {
  assert.equal(language.split(old).length, 2, 'Canonical language adapter changed: ' + old);
  language = language.replace(old, next);
}
replaceOnce("const href = node.getAttribute('href');", "const href = node.getAttribute('href').split(/[?#]/)[0];");
replaceOnce('header.append(control, status, summary);', 'header.prepend(control, status, summary);');
replaceOnce('async function select(lang) {', 'async function select(lang, full = true) {');
replaceOnce('    localizeShell(lang);\n    const api', '    localizeShell(lang);\n    if (!full) { status.textContent = ' + JSON.stringify(ui.initial) + '[lang === "pt" ? 1 : 2]; return; }\n    const api');
replaceOnce('\n})();', "\n  const initial = new URLSearchParams(location.search).get('lang');\n  if (initial === 'pt' || initial === 'es') select(initial, false);\n})();");
await writeFile(resolve(output, 'language.js'), language, 'utf8');
for (const name of ['portal.css', 'portal.mjs', 'search.mjs', 'manifest.mjs']) await copyFile(resolve(assets,name), resolve(output,name));
await writeFile(resolve(output,'search-index.json'),JSON.stringify(searchIndex));
await writeFile(resolve(output,'build-record.json'),JSON.stringify({pages:records,sections:searchIndex.length},null,2)+'\n');
console.log('Documentation portal: ' + records.length + ' canonical pages, ' + searchIndex.length + ' searchable sections.');
