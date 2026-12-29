import { createHash } from 'node:crypto';
import { coverageEvidence } from '../core/coverage-evidence.js';
import { fileRole } from '../scanner/lexical.js';
import { texts, translator } from './html-text.js';

const tableLimit = 1000;
const listLimit = 50;
const chartLimit = 10;
const unreadFileReasons = new Set(['source_format', 'not_read']);
const hashInside = ['HMAC', 'PBKDF2', 'HKDF'];
const families = {
  why_collision: ['MD5', 'SHA-1'], why_none: ['none'], why_old: ['DES', '3DES', 'RC4', 'Blowfish'], why_ecb: ['AES-ECB'],
  why_tamper: ['AES-CBC', 'AES-CFB', 'AES-OFB', 'ChaCha20'], why_legacy: ['DSA', 'DH'],
  why_quantum: ['RSA', 'ECDSA', 'ECDH', 'Schnorr', 'Ed25519', 'X25519', 'P-256', 'P-384', 'P-521', 'secp256k1']
};

// EN: The analyzed project is untrusted: controls, direction marks and lone surrogates become visible text.
// ES: El proyecto analizado no es confiable: controles, marcas de dirección y sustitutos sueltos quedan visibles.
// PT: O projeto analisado não é confiável: controles, marcas de direção e surrogates soltos viram texto visível.
export function visibleText(value) {
  return String(value).replace(/[\p{Cc}\p{Cs}\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/gu,
    character => '\\u' + character.charCodeAt(0).toString(16).padStart(4, '0'));
}

const entities = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const esc = value => visibleText(value).replace(/[&<>"']/g, character => entities[character]);

const hashOf = item => item.configuredHashAssessment?.algorithm ?? item.parameters?.configuredHash;
const marked = part => Boolean(part) && (part.status === 'blocked' || part.status === 'review' || part.risk === 'high');
// An algorithm that is only possible can still break the policy, so its assessment counts, never as confirmed.
const markedOptions = item => (item.possibleAlgorithmStatuses ?? []).filter(marked);
const maybeBlocked = item => item.status !== 'blocked' && markedOptions(item).some(option => option.status === 'blocked');
const flagged = item => marked(item) || marked(item.configuredHashAssessment) || markedOptions(item).length > 0;
const severity = item => item.status === 'blocked' ? 0 : maybeBlocked(item) ? 1
  : item.risk === 'high' || markedOptions(item).some(option => option.risk === 'high') ? 2
    : item.configuredHashAssessment?.risk === 'high' ? 3 : 4;
export const isTest = item => fileRole(String(item.file)) === 'test';
const confirmed = item => typeof item.algorithm === 'string' && item.algorithm !== '';
export const location = item => item.file + ':' + item.line;

function tally(values) {
  const counts = new Map();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
}

// EN: Every cause of incomplete coverage must have a group here; unknown reason codes are kept.
// ES: Toda causa de cobertura incompleta debe tener un grupo; los motivos desconocidos se conservan.
// PT: Toda causa de cobertura incompleta precisa de um grupo aqui; motivos desconhecidos são mantidos.
function gapGroups(report, ownOutput) {
  const groups = new Map();
  function add(code, file, libraries = []) {
    const key = code.replaceAll('-', '_');
    if (!groups.has(key)) groups.set(key, { key, code, files: new Set(), libraries: new Set() });
    const group = groups.get(key);
    if (file !== undefined) group.files.add(file);
    for (const library of libraries) group.libraries.add(library);
  }
  for (const item of report.semanticSkipped ?? []) {
    add(String(item.reason), item.file, item.libraries);
    if (item.nativeCalls?.length || item.nativeCallLimitReached) add('crypto-native-unsupported', item.file);
    if (item.suspectedTerms?.length) add('crypto-library-suspected', item.file);
  }
  for (const item of report.lexicalSkipped ?? []) add(String(item.reason), item.file);
  for (const file of report.skipped ?? []) add('not-read', file);
  for (const item of report.unsupportedFiles ?? []) add(item.kind === 'configuration' ? 'configuration' : 'source-format', item.file);
  const { coverage, inventory } = report;
  if (!coverage) add('coverage-missing');
  else if (coverage.truncated !== false) {
    add('truncated');
    if (coverage.timeLimitReached) add('time-limit');
    if (coverage.entryLimitReached || coverage.enumerationLimitReached) add('entry-limit');
  }
  if (coverageEvidence(report).publicSpkiLimited) add('public-key-limit');
  if (inventory?.incomplete === true) add('inventory-incomplete');
  for (const warning of inventory?.warnings ?? []) add('inventory-warning', warning);
  for (const item of report.scopeExclusions ?? []) {
    if (item.path === ownOutput || item.reason === 'infrastructure' && !String(item.path).includes('/')) continue;
    add('excluded-' + item.reason, item.path);
  }
  return [...groups.values()].sort((a, b) => (a.key === 'configuration') - (b.key === 'configuration'));
}

export function reportView(report, ownOutput) {
  const operations = report.operations ?? [];
  const used = operations.filter(confirmed);
  const attention = operations.filter(flagged).sort((a, b) => severity(a) - severity(b));
  const gaps = gapGroups(report, ownOutput);
  const unread = new Set(gaps.filter(group => unreadFileReasons.has(group.key)).flatMap(group => [...group.files]));
  for (const item of [...report.semanticSkipped ?? [], ...report.lexicalSkipped ?? []]) unread.add(item.file);
  const { coverage, inventory } = report;
  // EN: Each cause of a partial result gets its own sentence, so none hides another.
  // ES: Cada causa de un resultado parcial tiene su frase; ninguna oculta a otra.
  // PT: Cada causa de resultado parcial tem sua frase; nenhuma esconde a outra.
  const otherGap = Boolean(!coverage || coverage.truncated !== false || coverageEvidence(report).publicSpkiLimited);
  const inventoryGap = Boolean(inventory?.incomplete === true || inventory?.warnings?.length);
  return {
    operations, used, attention, gaps, otherGap, inventoryGap,
    attentionInTests: attention.filter(isTest).length,
    unknown: operations.length - used.length,
    blocked: operations.filter(item => item.status === 'blocked').length,
    maybeBlocked: operations.filter(maybeBlocked).length,
    unread: unread.size
  };
}

export function headline(view, t) {
  const sentences = [view.used.length ? t('found', { n: view.used.length, m: view.attention.length })
    : view.unknown ? t('onlyUnknown', { n: view.unknown }) : t('none')];
  if (!view.used.length && view.attention.length) sentences.push(t('sumReview', { n: view.attention.length }) + '.');
  if (view.blocked) sentences.push(t('blockedCount', { n: view.blocked }));
  if (view.maybeBlocked) sentences.push(t('maybeBlockedCount', { n: view.maybeBlocked }));
  if (view.unread) sentences.push(t(view.unread === 1 ? 'partialFile' : 'partialFiles', { n: view.unread }));
  if (view.otherGap) sentences.push(t('partialOther'));
  if (view.inventoryGap) sentences.push(t(view.unread || view.otherGap ? 'partialDepsToo' : 'partialDeps'));
  return sentences.join(' ');
}

function algorithmLabel(item, t) {
  const names = confirmed(item) ? item.algorithm
    : item.possibleAlgorithms?.length ? t('possible', { names: item.possibleAlgorithms.join(', ') }) : t('notIdentified');
  const details = Object.entries(item.parameters ?? {}).filter(([name]) => name !== 'configuredHash')
    .map(([name, value]) => name === 'parameterSetIdentifier' ? value : name + ' ' + value);
  if (hashOf(item)) details.push(t('hash') + ' ' + hashOf(item));
  return details.length ? names + ' (' + details.join(', ') + ')' : names;
}

const situation = (item, t) => (Object.hasOwn(texts.en, 'status_' + item.status) ? t('status_' + item.status) : item.status) +
  (item.risk === 'high' ? ', ' + t('high') : '');
const statusLabel = (item, t) => [situation(item, t),
  ...markedOptions(item).map(option => t('possible', { names: option.algorithm + ' (' + situation(option, t) + ')' }))].join('; ');

function versionLabel(item, t) {
  const version = item.libraryVersion;
  if (!version) return t('noCheck');
  if (version.status !== 'verified') return t('notChecked');
  return t('checked') + ' ' + (version.version ?? version.versions?.join(', ') ?? '');
}

const more = (count, t) => count > 0 ? '<p class="more">' + esc(t('more', { n: count })) + ' <code>cryptobridge scan</code></p>' : '';
const list = (values, t) => '<ul>' + values.slice(0, listLimit).map(value => '<li>' + esc(value) + '</li>').join('') + '</ul>' +
  more(values.length - listLimit, t);
const section = (id, title, body) => '<section id="' + id + '">\n<h2>' + esc(title) + '</h2>\n' + body + '\n</section>\n';

function table(caption, headings, rows) {
  return '<div class="scroll"><table><caption>' + esc(caption) + '</caption><thead><tr>' +
    headings.map(heading => '<th scope="col">' + esc(heading) + '</th>').join('') + '</tr></thead><tbody>' +
    rows.map(row => '<tr>' + row.map(cell => '<td>' + esc(cell) + '</td>').join('') + '</tr>').join('\n') + '</tbody></table></div>';
}

function chart(view, t) {
  let bars = tally(view.used.map(item => item.algorithm));
  if (!bars.length) return '';
  const rest = bars.slice(chartLimit).reduce((sum, [, count]) => sum + count, 0);
  bars = bars.slice(0, chartLimit);
  if (rest) bars.push([t('other'), rest]);
  const largest = Math.max(...bars.map(([, count]) => count));
  const drawn = bars.map(([name, count], index) => {
    const y = index * 30;
    const width = Math.max(2, Math.round(count / largest * 240));
    return '<g><title>' + esc(name + ': ' + count) + '</title>' +
      '<text x="0" y="' + (y + 19) + '">' + esc(name.length > 18 ? name.slice(0, 17) + '\u2026' : name) + '</text>' +
      '<rect x="150" y="' + (y + 5) + '" width="' + width + '" height="20" fill="#1f6fb2"></rect>' +
      '<text x="' + (158 + width) + '" y="' + (y + 19) + '">' + count + '</text></g>';
  }).join('\n');
  return section('chart', t('chart'), '<svg viewBox="0 0 440 ' + bars.length * 30 + '" role="img" aria-label="' +
    esc(t('chart')) + '">\n' + drawn + '\n</svg>');
}

// EN: Grouped by algorithm and inner hash; code comes before tests, and test-only groups go last.
// ES: Agrupado por algoritmo y hash interno; el código va antes que las pruebas.
// PT: Agrupado por algoritmo e hash interno; o código vem antes dos testes.
export function attentionGroups(view, t) {
  const groups = new Map();
  for (const item of view.attention) {
    const base = confirmed(item) ? item.algorithm
      : item.possibleAlgorithms?.length ? t('possible', { names: item.possibleAlgorithms.join(', ') }) : t('notIdentified');
    const hash = hashOf(item);
    const name = hash ? t('withHash', { name: base, hash }) : base;
    if (!groups.has(name)) groups.set(name, { name, items: [] });
    groups.get(name).items.push(item);
  }
  const testOnly = group => Number(group.items.every(isTest));
  return [...groups.values()].sort((a, b) => testOnly(a) - testOnly(b) || severity(a.items[0]) - severity(b.items[0]));
}

export function reasonFor(item, t) {
  if (item.status === 'blocked') return t('why_blocked');
  const inner = item.configuredHashAssessment;
  if (inner?.risk === 'high') {
    return t(hashInside.includes(item.algorithm) ? 'why_inner' : 'why_innerSign', { hash: inner.algorithm, algorithm: item.algorithm });
  }
  if (markedOptions(item).length) return t(maybeBlocked(item) ? 'why_maybeBlocked' : 'why_maybe');
  return t(Object.keys(families).find(key => families[key].includes(item.algorithm)) ?? 'why_review');
}

function firstLook(view, t) {
  const body = attentionGroups(view, t).map(({ name, items }) => {
    const code = items.filter(item => !isTest(item)).map(location);
    const tests = items.filter(isTest).map(location);
    return '<div class="group"><h3>' + esc(name) + ' <span>' + esc(statusLabel(items[0], t)) + '</span></h3><p>' +
      esc(reasonFor(items[0], t)) + '</p>' + (code.length ? list(code, t) : '') +
      (tests.length ? '<p class="sub">' + esc(t('testFiles')) + '</p>' + list(tests, t) : '') + '</div>';
  }).join('\n');
  return section('first', t('first'), body || '<p>' + esc(t('nothingFirst')) + '</p>');
}

const noManifest = 'No root package.json';
function warningList(warnings, t) {
  const items = warnings.slice(0, listLimit).map(warning => '<li>' +
    (warning === noManifest ? esc(t('noManifest')) + '<br>' : '') + '<code>' + esc(warning) + '</code></li>').join('');
  return '<ul>' + items + '</ul>' + more(warnings.length - listLimit, t);
}

export function gapText(group, t) {
  if (!Object.hasOwn(texts.en, 'reason_' + group.key)) return { title: t('otherGap') };
  return { title: t('title_' + group.key), text: t('reason_' + group.key, { n: group.files.size }) };
}

function unreadSection(view, t) {
  const body = view.gaps.map(group => {
    const { title, text } = gapText(group, t);
    const files = [...group.files];
    const detail = group.key === 'inventory_warning' ? warningList(files, t)
      : group.key === 'configuration' || !files.length ? '' : list(files, t);
    return '<div class="group"><h3>' + esc(title) + ' <code>' + esc(group.code) +
      '</code></h3>' + (text ? '<p>' + esc(text) + '</p>' : '') +
      (group.libraries.size ? '<p>' + esc(t('libraries') + ': ' + [...group.libraries].join(', ')) + '</p>' : '') +
      detail + '</div>';
  }).join('\n');
  return section('unread', t('unread'), body || '<p>' + esc(t('nothingUnread')) + '</p>');
}

function auxiliarySection(report, t) {
  const items = report.auxiliaryOperations ?? [];
  if (!items.length && !report.auxiliaryOperationsTruncated) return '';
  const title = t('sumAuxiliary', { n: items.length });
  const rows = items.slice(0, tableLimit).map(item => [
    location(item) + ':' + item.column, item.library + ' · ' + item.method,
    Object.hasOwn(texts.en, 'auxiliary_' + item.category) ? t('auxiliary_' + item.category) : '',
    ['minVersion', 'maxVersion', 'ciphers'].filter(key => typeof item.parameters?.[key] === 'string')
      .map(key => key + ': ' + item.parameters[key]).join(', ')
  ]);
  return '<section id="auxiliary"><details><summary>' + esc(title) + '</summary><p>' +
    esc(t('auxiliaryNote')) + '</p>' + (report.auxiliaryOperationsTruncated ? '<p>' + esc(t('auxiliaryLimit')) + '</p>' : '') +
    table(title, ['location', 'call', 'auxiliaryCategory', 'auxiliaryParameters'].map(key => t(key)), rows) +
    more(items.length - tableLimit, t) + '</details></section>';
}

function allUses(view, t) {
  if (!view.operations.length) return '';
  const rows = view.operations.slice(0, tableLimit).map(item => [location(item) + (isTest(item) ? ' (' + t('test') + ')' : ''),
    algorithmLabel(item, t), item.library + ' \u00b7 ' + item.method,
    Object.hasOwn(texts.en, 'purpose_' + item.purpose) ? t('purpose_' + item.purpose) : item.purpose ?? '',
    versionLabel(item, t), statusLabel(item, t)]);
  const headings = ['location', 'algorithm', 'call', 'purpose', 'versionChecked', 'situation'].map(key => t(key));
  return section('all', t('all'), table(t('all'), headings, rows) + more(view.operations.length - tableLimit, t));
}

const styles = `
body{margin:0;background:#f7f5ef;color:#182b39;font:16px/1.5 system-ui,sans-serif}
main,header,footer{max-width:960px;margin:0 auto;padding:16px}
h1,h2,h3{color:#152c3d;line-height:1.25}h1,h2{font-family:Georgia,serif}
h2{border-top:1px solid #c9c8bf;padding-top:16px}h3 span,h3 code{font:14px system-ui,sans-serif;color:#52606a}
.meta,.more,.sub,footer{color:#52606a}.lead{font-size:20px}
dl{display:flex;flex-wrap:wrap;gap:12px;padding:0}dl div{flex:1 1 180px;border:1px solid #c9c8bf;padding:12px}
dt{color:#52606a}dd{margin:0;font-size:32px}dd small{font-size:14px;color:#52606a}
svg{width:100%;max-width:560px;height:auto;font-size:15px;fill:#182b39}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse}caption{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
th,td{border-bottom:1px solid #c9c8bf;padding:6px;text-align:left;vertical-align:top}th:first-child{width:18%}
li,h1,h3,.meta,td:first-child{overflow-wrap:anywhere}td{overflow-wrap:break-word}
button{background:#152c3d;color:#fff;border:0;padding:10px 16px;font:inherit;cursor:pointer}
a{color:#152c3d}a:focus-visible,button:focus-visible{outline:3px solid #1f6fb2;outline-offset:2px}
@media print{@page{size:A4;margin:14mm}body{background:#fff;color:#000;font-size:11pt}h1,h2,h3,dd,dt,.meta,.more,.sub,footer,h3 span,h3 code,dd small{color:#000}
dl{flex-wrap:nowrap;gap:6px}dl div{flex:1 1 0;padding:6px}#all table{table-layout:fixed}#all table{font-size:9pt}#all th{box-sizing:border-box;padding:4px}#all td{padding:4px}#all th:nth-child(1){width:15%}#all th:nth-child(2){width:18%}#all th:nth-child(3){width:26%}#all th:nth-child(4){width:14%}#all th:nth-child(5){width:12%}#all th:nth-child(6){width:15%}
button{display:none}.scroll{overflow:visible}thead{display:table-header-group}tr,li,dl div,svg{break-inside:avoid}h2,h3,.group p{break-after:avoid}thead,tbody tr:first-child{break-after:avoid}dd small{display:block;line-height:1.3}}
`;
const script = "\ndocument.getElementById('print').addEventListener('click', () => window.print());\n";
const sourceHash = body => "'sha256-" + createHash('sha256').update(body).digest('base64') + "'";

// EN: The fixed start of every report: with this policy first, a browser runs no other script in the file.
// ES: Inicio fijo del informe: con esta política al principio, el navegador no ejecuta otro script.
// PT: Início fixo do relatório: com essa política no começo, o navegador não executa outro script.
export function reportPrefix(lang) {
  return '<!doctype html>\n<html lang="' + (lang === 'pt' ? 'pt-BR' : lang) + '">\n<head>\n<meta charset="utf-8">\n' +
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src ' + sourceHash(styles) +
    '; script-src ' + sourceHash(script) + '; base-uri \'none\'; form-action \'none\'">';
}

export function renderReport(report, { lang = 'en', project, generatedAt = new Date(), ownOutput }) {
  const t = translator(lang);
  const locale = lang === 'pt' ? 'pt-BR' : lang;
  const view = reportView(report, ownOutput);
  const day = [generatedAt.getFullYear(), generatedAt.getMonth() + 1, generatedAt.getDate()]
    .map(part => String(part).padStart(2, '0')).join('-');
  const when = new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' }).format(generatedAt);
  const policy = report.policyVersion + (report.policySha256 ? ' (sha256 ' + String(report.policySha256).slice(0, 12) + ')' : '');
  const figures = [['confirmed', view.used.length], ['attention', view.attention.length],
    ['unknownCount', view.unknown], ['unreadCount', view.unread]];
  const names = tally((report.findings ?? []).map(item => item.algorithm));
  const next = [view.attention.length && 'nextReview', (view.unread || view.otherGap) && 'nextUnread', 'nextCheck'].filter(Boolean);
  const paragraphs = keys => keys.map(key => '<p>' + esc(t(key)) + '</p>').join('\n');
  return reportPrefix(lang) + '\n' +
    '<meta name="generator" content="CryptoBridge report">\n' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">\n' +
    '<title>' + esc(t('report') + ' - ' + project + ' - ' + day) + '</title>\n<style>' + styles + '</style>\n</head>\n<body>\n' +
    '<header>\n<h1>CryptoBridge</h1>\n<p class="meta">' +
    esc([t('project') + ': ' + project, t('date') + ': ' + when, t('version') + ': ' + report.scannerVersion,
      t('policy') + ': ' + policy].join(' \u00b7 ')) +
    '</p>\n<button type="button" id="print">' + esc(t('print')) + '</button>\n</header>\n<main>\n' +
    '<p class="lead">' + esc(headline(view, t)) + '</p>\n<dl>' +
    figures.map(([key, value]) => '<div><dt>' + esc(t(key)) + '</dt><dd>' + value +
      (key === 'attention' && view.attentionInTests ? ' <small>(' + esc(t('inTests', { n: view.attentionInTests })) + ')</small>' : '') +
      '</dd></div>').join('') + '</dl>\n' +
    chart(view, t) + firstLook(view, t) + unreadSection(view, t) + allUses(view, t) + auxiliarySection(report, t) +
    (names.length ? section('names', t('names'), '<p>' + esc(t('namesNote')) + '</p>' +
      table(t('names'), [t('algorithm'), t('count')], names)) : '') +
    section('next', t('next'), paragraphs(next)) +
    section('limits', t('limits'), paragraphs(['limitStatic', 'limitVerdict'])) +
    '</main>\n<footer>\n' + paragraphs(['limitShare']) +
    '\n<p><a href="https://github.com/MxSGameJPS/CryptoBridge#readme">' + esc(t('docs')) + '</a></p>\n</footer>\n' +
    '<script>' + script + '</script>\n</body>\n</html>\n';
}
