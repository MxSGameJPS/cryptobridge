import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { applyLandingPolicy, verifyLandingPolicy } from '../lib/static-csp.mjs';

const source = '<!doctype html><html><head><meta charSet="utf-8"/><script src="/_next/static/chunks/app.js"></script></head><body><script>self.__next_f.push([0])</script></body></html>';

test('policy precedes scripts and authorizes exactly the built inline content', () => {
  const result = applyLandingPolicy(source);
  const digest = createHash('sha256').update('self.__next_f.push([0])').digest('base64');
  assert.equal(result.inlineHashes, 1);
  assert.ok(result.policy.includes("'sha256-" + digest + "'"));
  assert.ok(result.html.indexOf('Content-Security-Policy') < result.html.indexOf('<script'));
  assert.doesNotMatch(result.policy, /unsafe-inline|unsafe-eval/);
  assert.deepEqual(verifyLandingPolicy(result.html), { policy: result.policy, inlineHashes: 1 });
  assert.throws(() => verifyLandingPolicy(result.html.replace('push([0])', 'push([1])')));
  assert.throws(() => verifyLandingPolicy(source));
  assert.throws(() => applyLandingPolicy(result.html));
});

test('review external scripts, inline handlers and styles instead of relaxing policy', () => {
  for (const candidate of [
    source.replace('/_next/static/chunks/app.js', 'https://example.invalid/app.js'),
    source.replace('<body>', '<body onclick="alert(1)">'),
    source.replace('<body>', '<body style="color:red">'),
    source.replace('</head>', '<style>body{color:red}</style></head>')
  ]) assert.throws(() => applyLandingPolicy(candidate));
});
