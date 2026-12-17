import { labels, ui } from './manifest.mjs';
import { findSections, snippet } from './search.mjs';

const input = document.querySelector('#docs-search');
const results = document.querySelector('#search-results');
const status = document.querySelector('#search-status');
const controls = document.querySelector('.language-control');
let language = new URLSearchParams(location.search).get('lang');
if (!['pt', 'es'].includes(language)) language = 'en';
let indexPromise;
let request = 0;
const localeIndex = () => language === 'pt' ? 1 : language === 'es' ? 2 : 0;
const t = key => ui[key][localeIndex()];

function route(page, fragment = '') {
  return page + '.html' + (language === 'en' ? '' : '?lang=' + language) + fragment;
}

function updateShell() {
  const i = localeIndex();
  for (const node of document.querySelectorAll('[data-i18n]')) node.textContent = t(node.dataset.i18n);
  input.placeholder = t('placeholder');
  document.querySelector('.navigation nav').setAttribute('aria-label', t('navigation'));
  for (const node of document.querySelectorAll('[data-home]')) node.href = language === 'pt' ? '/pt-br/' : language === 'es' ? '/es/' : '/';
  for (const node of document.querySelectorAll('[data-doc-page]')) node.textContent = labels[node.dataset.docPage][i];
  for (const node of document.querySelectorAll('[data-adjacent]')) node.querySelector('strong').textContent = labels[node.dataset.adjacent][i];
  for (const node of document.querySelectorAll('a[href]')) {
    const href = node.getAttribute('href');
    const match = href.match(/^([a-z][a-z0-9-]*)\.html(?:\?lang=(?:en|pt|es))?(#.*)?$/);
    if (match && Object.hasOwn(labels,match[1])) node.setAttribute('href',route(match[1],match[2] || ''));
  }
}
function syncToc() {
  for (const node of document.querySelectorAll('.toc a[href^="#"]')) {
    const target = document.getElementById(node.getAttribute('href').slice(1));
    if (target) node.textContent = target.textContent.trim();
  }
}
function openFragment() {
  let id;
  try { id = decodeURIComponent(location.hash.slice(1)); } catch { return; }
  const target = document.getElementById(id);
  if (!target) return;
  for (let parent = target.parentElement; parent; parent = parent.parentElement) {
    if (parent.tagName === 'DETAILS') parent.open = true;
  }
  target.scrollIntoView({ block: 'start' });
}

async function search() {
  const current = ++request;
  const query = input.value.trim();
  results.replaceChildren();
  results.hidden = true;
  status.textContent = '';
  if (!query) return;
  status.textContent = t('loading');
  try {
    if (!indexPromise) indexPromise = fetch('search-index.json', { credentials: 'same-origin' }).then(response => {
      if (!response.ok) throw new Error('Index unavailable');
      return response.json();
    }).catch(error => { indexPromise = undefined; throw error; });
    const index = await indexPromise;
    if (current !== request) return;
    const matches = findSections(index, query);
    status.textContent = matches.length ? t('resultCount') + ' ' + matches.length : t('noResults');
    for (const entry of matches) {
      const li = document.createElement('li');
      const link = document.createElement('a');
      const name = document.createElement('strong');
      const heading = document.createElement('span');
      const preview = document.createElement('small');
      link.href = route(entry.page, '#' + encodeURIComponent(entry.id));
      name.textContent = labels[entry.page][localeIndex()];
      heading.textContent = entry.heading;
      preview.textContent = snippet(entry.text, query);
      link.append(name, heading, preview);
      li.append(link);
      results.append(li);
    }
    results.hidden = !matches.length;
  } catch {
    if (current === request) status.textContent = t('unavailable');
  }
}

input.addEventListener('input', search);
function applyLanguage(next) {
  language = next;
  const url = new URL(location.href);
  if (language === 'en') url.searchParams.delete('lang');
  else url.searchParams.set('lang',language);
  history.replaceState(null,'',url);
}
controls?.addEventListener('click', event => {
  const button = event.target.closest('button[data-language]');
  if (!button) return;
  applyLanguage(button.dataset.language);
  updateShell();
  syncToc();
  void search();
});
// EN: language.js runs first; honor a selection made before this module loaded.
// ES: language.js se ejecuta primero; respetar una selección hecha antes de cargar este módulo.
// PT: language.js executa primeiro; respeitar uma seleção feita antes de este módulo carregar.
const selected = controls?.querySelector('button[aria-pressed="true"]')?.dataset.language;
if (selected && selected !== language) applyLanguage(selected);
const translationStatus = document.querySelector('.language-status');
if (translationStatus) new MutationObserver(syncToc).observe(translationStatus,{ childList: true, characterData: true, subtree: true });
if (matchMedia('(max-width: 760px)').matches) document.querySelector('.navigation').open = false;
window.addEventListener('hashchange', openFragment);
updateShell();
syncToc();
if (location.hash) openFragment();
