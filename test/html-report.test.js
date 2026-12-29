import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { coverageEvidence } from '../packages/core/coverage-evidence.js';
import { renderReport, visibleText } from '../packages/reports/html.js';
import { texts } from '../packages/reports/html-text.js';
import { summaryLines } from '../packages/cli/summary.js';

const options = { lang: 'en', project: 'sample', generatedAt: new Date('2026-01-02T03:04:05Z') };

function report(extra = {}) {
  return {
    scannerVersion: '0.0.0', policyVersion: 'test', policySha256: null, findings: [], operations: [],
    semanticSkipped: [], skipped: [], lexicalSkipped: [], coverage: { truncated: false },
    scopeExclusions: [], unsupportedFiles: [], inventory: { warnings: [] }, ...extra
  };
}

function operation(index, extra = {}) {
  return { file: 'src/file' + index + '.js', line: index + 1, library: 'node:crypto', method: 'createHash',
    purpose: 'hash', algorithm: 'MD5', status: 'review', risk: 'high', ...extra };
}

const render = (value, extra) => renderReport(value, { ...options, ...extra });
const section = (html, id) => html.split('<section ').find(part => part.startsWith('id="' + id + '">'))?.split('</section>')[0] ?? '';
const figures = html => [...html.matchAll(/<dd>(\d+)<\/dd>/g)].map(match => Number(match[1]));

test('hostile names stay text and add no tag', () => {
  const hostile = '<img src=x onerror=alert(1)>"><script>alert(2)</script>\'\u202e\u001b[31m\u2028\ud800';
  const value = report({
    operations: [operation(0, { file: hostile, library: hostile, method: hostile, purpose: hostile, algorithm: hostile, status: hostile }),
      operation(1, { algorithm: null, possibleAlgorithms: [hostile], parameters: { [hostile]: hostile, configuredHash: hostile },
        libraryVersion: { status: 'verified', version: hostile } })],
    findings: [{ algorithm: hostile }], skipped: [hostile],
    semanticSkipped: [{ file: hostile, reason: hostile, libraries: [hostile] }],
    unsupportedFiles: [{ file: hostile, kind: 'source-format' }],
    scopeExclusions: [{ path: hostile, reason: hostile }], inventory: { warnings: [hostile] }, policyVersion: hostile
  });
  const html = render(value, { project: hostile });
  assert.doesNotMatch(html, /<img/i);
  assert.equal(html.match(/<script/gi).length, 1);
  assert.equal(html.match(/<style/gi).length, 1);
  assert.doesNotMatch(html, /[\u202e\u001b\u2028\ud800]/);
  assert.ok(html.includes('\\u202e') && html.includes('\\u001b') && html.includes('\\ud800'));
  assert.doesNotMatch(html, /<[^>]*\son[a-z]+\s*=/i);
  const terminal = summaryLines(value, { lang: 'en', project: hostile, path: 'report.html', version: '0.0.0' }).join('\n');
  assert.doesNotMatch(terminal, /[\u202e\u001b\u2028\ud800]/);
  assert.equal(visibleText('a\u0085\u061c\u2066b'), 'a\\u0085\\u061c\\u2066b');
  assert.equal(visibleText('\ud83d\ude00'), '\ud83d\ude00');
});

test('the security policy hashes match the page and nothing external is loaded', () => {
  const html = render(report({ operations: [operation(0)] }));
  assert.match(html, /^<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy"/);
  const csp = html.match(/http-equiv="Content-Security-Policy" content="([^"]*)"/)[1];
  for (const [tag, directive] of [['style', 'style-src'], ['script', 'script-src']]) {
    const body = html.split('<' + tag + '>')[1].split('</' + tag + '>')[0];
    assert.ok(csp.includes(directive + " 'sha256-" + createHash('sha256').update(body).digest('base64') + "'"), tag);
  }
  assert.ok(csp.startsWith("default-src 'none'; "));
  assert.ok(csp.endsWith("base-uri 'none'; form-action 'none'"));
  assert.doesNotMatch(html, /<[^>]*\s(style|on[a-z]+)\s*=/i);
  assert.doesNotMatch(html, /http:|<link|<img|<iframe|src=|url\(|@import/i);
  assert.ok(Buffer.from(html).subarray(0, 1024).toString().includes('<meta name="generator" content="CryptoBridge report">'));
  assert.equal(html.match(/<h1/g).length, 1);
  assert.match(html, /<svg[^>]*role="img"[^>]*aria-label="[^"]+"/);
});

test('numbers match the report data and candidates are not confirmed', () => {
  const html = render(report({
    operations: [operation(0), operation(1, { algorithm: 'SHA-256', status: 'verify-context', risk: undefined }),
      operation(2, { algorithm: null, possibleAlgorithms: ['HMAC'], status: 'unknown', risk: undefined })],
    findings: [{ algorithm: 'RSA' }, { algorithm: 'RSA' }]
  }));
  assert.deepEqual(figures(html), [2, 1, 1, 0]);
  assert.ok(section(html, 'all').includes('possible: HMAC'));
  assert.equal(section(html, 'all').match(/<tr>/g).length, 4);
  assert.doesNotMatch(section(html, 'chart'), /HMAC|RSA/);
  assert.match(section(html, 'names'), /RSA<\/td><td>2/);
  assert.match(section(html, 'names'), /not confirmed uses/);
  assert.doesNotMatch(section(html, 'first'), /SHA-256/);
});

test('long lists are cut with the number left out', () => {
  const operations = Array.from({ length: 1005 }, (_, index) => operation(index));
  const html = render(report({ operations, skipped: Array.from({ length: 53 }, (_, index) => 'x' + index) }));
  assert.ok(section(html, 'all').includes('5 more; use <code>cryptobridge scan</code>'));
  assert.ok(section(html, 'first').includes('955 more; use <code>cryptobridge scan</code>'));
  assert.ok(section(html, 'unread').includes('3 more; use <code>cryptobridge scan</code>'));
});

test('the chart keeps ten algorithms and groups the rest', () => {
  const operations = Array.from({ length: 13 }, (_, index) => operation(index, { algorithm: 'A' + index }));
  const chart = section(render(report({ operations })), 'chart');
  assert.equal(chart.match(/<rect/g).length, 11);
  assert.ok(chart.includes('<title>Other: 3</title>'));
  assert.equal(section(render(report()), 'chart'), '');
});

test('zero uses is worded as a bounded statement', () => {
  const html = render(report());
  assert.ok(html.includes('none found in the files that could be read'));
  assert.doesNotMatch(html, /results may be missing|fully confirmed/);
});

const causes = {
  'missing coverage': { coverage: undefined },
  truncated: { coverage: { truncated: true, timeLimitReached: true } },
  skipped: { skipped: ['locked.js'] },
  semanticSkipped: { semanticSkipped: [{ file: 'a.js', reason: 'brand-new-reason' }] },
  lexicalSkipped: { lexicalSkipped: [{ file: 'a.js', reason: 'finding-limit' }] },
  'inventory incomplete': { inventory: { warnings: [], incomplete: true } },
  'inventory warning': { inventory: { warnings: ['No root package.json'] } },
  'public key context limit': { coverage: { truncated: false, resolver: { publicSpkiContextLimitHits: 1 } } },
  'public key scan limit': { coverage: { truncated: false, resolver: { publicSpkiScanLimitHits: 1 } } }
};

test('every cause of incomplete analysis is shown', () => {
  for (const [name, extra] of Object.entries(causes)) {
    const value = report(extra);
    assert.equal(coverageEvidence(value).analysisIncomplete, true, name);
    const html = render(value);
    assert.match(section(html, 'unread'), /<h3>/, name);
    assert.match(html, /results may be missing|could not be fully confirmed/, name);
  }
  assert.ok(section(render(report(causes.semanticSkipped)), 'unread').includes('brand-new-reason'));
  assert.ok(section(render(report(causes['inventory warning'])), 'unread').includes('No root package.json'));
});

test('formats and exclusions are listed but the automatic output exclusion is not', () => {
  const value = report({ unsupportedFiles: [{ file: 'view.vue', kind: 'source-format' }, { file: 'package.json', kind: 'configuration' }],
    scopeExclusions: [{ path: 'dist', reason: 'generated-directory' }, { path: '.git', reason: 'infrastructure' },
      { path: 'out.html', reason: 'explicit' }] });
  const html = render(value, { ownOutput: 'out.html' });
  const unread = section(html, 'unread');
  assert.ok(unread.includes('view.vue') && unread.includes('dist') && unread.includes('Configuration files (1)'));
  assert.doesNotMatch(unread, /<li>package\.json/);
  assert.doesNotMatch(unread, /out\.html|\.git/);
  assert.deepEqual(figures(html), [0, 0, 0, 1]);
});

test('the three languages have the same keys and make no promise', () => {
  const keys = Object.keys(texts.en).sort();
  for (const lang of ['pt', 'es']) assert.deepEqual(Object.keys(texts[lang]).sort(), keys, lang);
  // why_collision names TLS certificates, not a certification of the project.
  const negations = new Set(['limitVerdict', 'why_collision']);
  for (const [lang, dictionary] of Object.entries(texts)) {
    for (const [key, value] of Object.entries(dictionary)) {
      if (negations.has(key)) continue;
      assert.doesNotMatch(value, /\b(secure|insecure|safe|unsafe|segur[oa]s?|insegur[oa]s?|certified|certificad[oa]s?|guaranteed?|garantid[oa]s?|garantizad[oa]s?)\b/i, lang + ' ' + key);
    }
    const html = render(report({ operations: [operation(0)], skipped: ['a'] }), { lang });
    assert.doesNotMatch(html, /\{[a-z]+\}|undefined/, lang);
  }
});

const inner = (algorithm, hash, extra = {}) => operation(0, { algorithm, status: 'verify-context', risk: undefined,
  configuredHashAssessment: { algorithm: hash, status: 'review', risk: 'high' }, ...extra });
const first = (operations, lang) => section(render(report({ operations }), { lang }), 'first');

test('the reason follows the family, in the given order', () => {
  const plain = algorithm => operation(0, { algorithm, risk: undefined });
  const cases = [
    [operation(0, { status: 'blocked' }), 'why_blocked'], [inner('HMAC', 'SHA-1'), 'why_inner'], [inner('PBKDF2', 'SHA-1'), 'why_inner'],
    [inner('HKDF', 'MD5'), 'why_inner'], [inner('RSA', 'SHA-1'), 'why_innerSign'], [plain('MD5'), 'why_collision'],
    [plain('SHA-1'), 'why_collision'], [plain('none'), 'why_none'],
    ...['DES', '3DES', 'RC4', 'Blowfish'].map(name => [plain(name), 'why_old']), [plain('AES-ECB'), 'why_ecb'],
    ...['AES-CBC', 'AES-CFB', 'AES-OFB', 'ChaCha20'].map(name => [plain(name), 'why_tamper']),
    ...['RSA', 'ECDSA', 'ECDH', 'Schnorr', 'Ed25519', 'X25519', 'P-256', 'P-384', 'P-521', 'secp256k1'].map(name => [plain(name), 'why_quantum']),
    [plain('DSA'), 'why_legacy'], [plain('DH'), 'why_legacy'], [plain('Other'), 'why_review']
  ];
  for (const lang of ['en', 'pt', 'es']) {
    for (const [item, key] of cases) {
      const hash = item.configuredHashAssessment?.algorithm;
      const expected = texts[lang][key].replaceAll('{hash}', hash).replaceAll('{algorithm}', item.algorithm);
      assert.ok(first([item], lang).includes('<p>' + expected.replaceAll('"', '&quot;') + '</p>'), lang + ' ' + item.algorithm + ' ' + key);
    }
  }
  assert.doesNotMatch(first([inner('HMAC', 'SHA-1')], 'en'), /weak for/);
});

const headings = html => [...html.matchAll(/<h3>([^<]*)/g)].map(match => match[1].trim());

test('groups split by inner hash and are ordered by severity', () => {
  const operations = [operation(0, { algorithm: 'P-256', risk: undefined }), inner('HMAC', 'SHA-1'),
    operation(2, { algorithm: 'HMAC', risk: undefined }), operation(3, { algorithm: 'DES' }),
    operation(4, { algorithm: 'none', status: 'blocked' })];
  assert.deepEqual(headings(first(operations, 'en')), ['none', 'DES', 'HMAC with SHA-1', 'P-256', 'HMAC']);
  assert.deepEqual(headings(first([inner('HMAC', 'SHA-1')], 'pt')), ['HMAC com SHA-1']);
});

test('test files are counted apart and listed after the code', () => {
  const operations = [operation(0, { file: 'test/a.js' }), operation(1, { file: 'src/b.js' }), operation(2, { file: 'x.test.js' }),
    operation(3, { algorithm: 'DES', file: 'test/c.js' }), operation(4, { algorithm: 'RSA', risk: undefined, file: 'src/d.js' })];
  const html = render(report({ operations }));
  const look = section(html, 'first');
  assert.deepEqual(headings(look), ['MD5', 'RSA', 'DES']);
  assert.ok(look.indexOf('src/b.js') < look.indexOf('In test files:') && look.indexOf('In test files:') < look.indexOf('test/a.js'));
  assert.ok(html.includes('<dd>5 <small>(3 in test files)</small></dd>'));
  assert.ok(section(html, 'all').includes('test/a.js:1 (test)'));
  assert.ok(section(html, 'all').includes('<td>src/b.js:2</td>'));
  const terminal = summaryLines(report({ operations }), { lang: 'en', project: 'p', path: 'r.html', version: '0' });
  assert.ok(terminal.includes('Need attention: 5 (3 in test files)'));
  assert.ok(terminal.includes('  MD5 (3), RSA (1), DES (1)'));
});

test('each cause of a partial result has its own sentence', () => {
  const lead = extra => render(report(extra)).match(/<p class="lead">([^<]*)/)[1];
  const unread = { skipped: ['a'] }, cut = { coverage: { truncated: true } }, list = { inventory: { warnings: ['x'] } };
  assert.ok(lead(unread).includes('1 file could not be read in full'));
  assert.ok(lead({ skipped: ['a', 'b'] }).includes('2 files could not be read in full'));
  assert.ok(lead(cut).includes('The analysis stopped early or is partial'));
  assert.doesNotMatch(lead(cut), /could not be read in full/);
  assert.ok(lead(list).includes('The code was read, but the list of dependencies could not be fully confirmed.'));
  assert.doesNotMatch(lead(list), /results may be missing/);
  assert.doesNotMatch(section(render(report(list)), 'next'), /could not be read/);
  const all = lead({ ...unread, ...cut, ...list });
  assert.ok(all.includes('1 file could not') && all.includes('stopped early') && all.includes('The list of dependencies could not'));
  assert.doesNotMatch(all, /The code was read/);
});

test('gaps have a short title, a sentence and a code, and warnings are explained first', () => {
  for (const [lang, dictionary] of Object.entries(texts)) {
    for (const [key, value] of Object.entries(dictionary)) {
      if (!key.startsWith('title_')) continue;
      assert.ok(value.split(' ').length >= 2 && value.split(' ').length <= 5, lang + ' ' + key + ': ' + value);
      assert.ok(dictionary['reason_' + key.slice(6)], lang + ' ' + key);
    }
  }
  const value = report({ semanticSkipped: [{ file: 'a.js', reason: 'parse-error' }],
    inventory: { warnings: ['No root package.json', 'Unsupported workspace patterns'] } });
  const unread = section(render(value, { lang: 'pt' }), 'unread');
  assert.ok(unread.includes('<h3>Arquivo não interpretado <code>parse-error</code></h3><p>O arquivo não pôde ser interpretado.</p>'));
  assert.ok(unread.includes(texts.pt.reason_inventory_warning));
  assert.ok(unread.includes('<li>' + texts.pt.noManifest + '<br><code>No root package.json</code></li>'));
  assert.ok(unread.includes('<li><code>Unsupported workspace patterns</code></li>'));
});

test('known purposes are translated, unknown ones stay, and the call has a separator', () => {
  const operations = [operation(0, { library: 'notp', method: 'totp.verify', purpose: 'password-hashing' }),
    operation(1, { purpose: 'brand-new' })];
  const all = section(render(report({ operations }), { lang: 'pt' }), 'all');
  assert.ok(all.includes('notp \u00b7 totp.verify'));
  assert.ok(all.includes('<td>hash de senha</td>'));
  assert.ok(all.includes('<td>brand-new</td>'));
});

test('captions are for screen readers, figures use the system font and printing keeps one row', () => {
  const css = render(report({ operations: [operation(0)] })).match(/<style>([\s\S]*?)<\/style>/)[1];
  assert.match(css, /caption\{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset\(50%\)\}/);
  assert.match(css, /h1,h2\{font-family:Georgia,serif\}/);
  assert.doesNotMatch(css, /(dd|h3)[^{}]*\{[^}]*Georgia/);
  const print = css.slice(css.indexOf('@media print'));
  assert.match(print, /dl\{flex-wrap:nowrap/);
  assert.match(print, /#all table\{table-layout:fixed\}/);
  assert.match(css, /td\{overflow-wrap:break-word\}/);
});

test('a possible algorithm that the policy marks needs attention without being confirmed', () => {
  const unresolved = (index, possibleAlgorithmStatuses) => operation(index, { algorithm: null, status: 'unknown', risk: undefined,
    possibleAlgorithms: possibleAlgorithmStatuses.map(item => item.algorithm), possibleAlgorithmStatuses });
  const safe = { algorithm: 'SHA-256', status: 'verify-context' };
  const blocked = unresolved(0, [{ algorithm: 'MD5', status: 'blocked', risk: 'high' }, safe]);
  const review = unresolved(1, [{ algorithm: 'SHA-1', status: 'review' }, safe]);
  const html = render(report({ operations: [review, blocked, unresolved(2, [safe])] }));
  assert.deepEqual(figures(html), [0, 2, 3, 0]);
  assert.match(html, /<p class="lead">[^<]*Need attention: 2\. Possibly blocked by the policy: 1\./);
  const first = section(html, 'first');
  assert.ok(first.indexOf('src/file0.js:1') < first.indexOf('src/file1.js:2') && !first.includes('src/file2.js'));
  assert.ok(first.includes('the policy blocks at least one of the possible ones'));
  assert.ok(section(html, 'all').includes('possible: MD5 (blocked by policy, high risk)'));
  assert.doesNotMatch(html, /\sBlocked by the policy: /);
});
