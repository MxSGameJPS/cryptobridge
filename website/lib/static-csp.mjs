import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

export const landingPages = Object.freeze(['index.html', 'pt-br/index.html', 'es/index.html']);
const marker = /<meta http-equiv="Content-Security-Policy" content="([^"]+)" data-cb-csp="1">/g;
const hash = text => "'sha256-" + createHash('sha256').update(text.replace(/\r\n?/g, '\n'), 'utf8').digest('base64') + "'";

function policyFor(html) {
  assert.doesNotMatch(html, /<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy/i, 'Unexpected existing CSP');
  const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\b[^>]*>/gi)];
  const markup = html.replace(/<script\b[^>]*>[\s\S]*?<\/script\b[^>]*>/gi, ' ').replace(/<!--[\s\S]*?--!?>/g, ' ');
  assert.doesNotMatch(markup, /<script\b|<style\b|<[^>]+\s(?:style|on[a-z]+)\s*=/i, 'Review unexpected inline executable markup or styles');
  const hashes = new Set();
  for (const [, attributes, body] of scripts) {
    const src = attributes.match(/(?:^|\s)src\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
    assert.doesNotMatch(attributes, /\son[a-z]+\s*=/i);
    if (src) {
      assert.match(src[1] ?? src[2], /^\/_next\/static\/[a-zA-Z0-9_./-]+\.js(?:\?[a-zA-Z0-9_=&.-]+)?$/, 'Unexpected external script');
      assert.equal(body.trim(), '', 'Unexpected body in external script');
    } else {
      assert.doesNotMatch(attributes, /\bsrc\s*=/i, 'Unexpected script source syntax');
      assert.ok(body.length && !body.includes('\0'), 'Unexpected empty or invalid inline script');
      hashes.add(hash(body));
    }
  }
  assert.ok(hashes.size > 0 && hashes.size <= 64, 'Review Next.js bootstrap script inventory');
  return {
    policy: ["default-src 'none'", "script-src 'self' " + [...hashes].sort().join(' '), "style-src 'self'", "img-src 'self'", "font-src 'self'", "connect-src 'self'", "worker-src 'self'", "object-src 'none'", "base-uri 'none'", "form-action 'none'"].join('; '),
    inlineHashes: hashes.size
  };
}

export function applyLandingPolicy(html) {
  const result = policyFor(html);
  const head = /<head(?:\s[^>]*)?>\s*<meta\s+charset=["']utf-8["']\s*\/?\s*>/i;
  assert.match(html, head, 'Expected UTF-8 meta at start of static head');
  const meta = '<meta http-equiv="Content-Security-Policy" content="' + result.policy + '" data-cb-csp="1">';
  return { html: html.replace(head, value => value + meta), ...result };
}

export function verifyLandingPolicy(html) {
  const matches = [...html.matchAll(marker)];
  assert.equal(matches.length, 1, 'Missing or duplicate generated landing CSP');
  const original = html.replace(marker, '');
  const expected = applyLandingPolicy(original);
  assert.equal(html, expected.html, 'Static landing CSP or bootstrap bytes changed');
  return { policy: expected.policy, inlineHashes: expected.inlineHashes };
}
