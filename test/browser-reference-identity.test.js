import { test } from 'node:test';
import assert from 'node:assert/strict';
import { browserReferenceIdentity } from '../reference/browser/identity.js';

const manifest = { name: 'playwright-core', version: '1.56.1' };
const webkit = { name: 'webkit', revision: '2215', browserVersion: '26.0', revisionOverrides: { 'example-platform': '2000' } };
const shell = { name: 'chromium-headless-shell', revision: '1194', browserVersion: '141.0.7390.37' };

test('browser reference identity separates declared build revision from version string', () => {
  assert.deepEqual(browserReferenceIdentity('webkit', manifest, { browsers: [webkit] }), {
    playwrightVersion: '1.56.1', browserName: 'webkit', declaredRevision: '2215', declaredBrowserVersion: '26.0'
  });
  assert.equal(browserReferenceIdentity('chromium', manifest, { browsers: [shell] }).browserName, 'chromium-headless-shell');
  assert.notEqual(browserReferenceIdentity('webkit', manifest, { browsers: [{ ...webkit, revision: '2227' }] }).declaredRevision, '2215');
});

test('browser reference identity rejects missing, malformed and ambiguous metadata', () => {
  for (const rows of [[], [webkit, webkit], [{ ...webkit, revision: '/private/path' }], [{ ...webkit, browserVersion: 'unknown' }]]) {
    assert.throws(() => browserReferenceIdentity('webkit', manifest, { browsers: rows }), TypeError);
  }
  assert.throws(() => browserReferenceIdentity('webkit', { ...manifest, name: 'other' }, { browsers: [webkit] }), TypeError);
  assert.throws(() => browserReferenceIdentity('unknown', manifest, { browsers: [webkit] }), TypeError);
});
