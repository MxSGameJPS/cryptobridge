import assert from 'node:assert/strict';

export function verifyPreviewSharing(head) {
  assert.doesNotMatch(head, /<link\b[^>]*(?:rel="canonical"|hreflang=)|<meta\b[^>]*property="og:(?:url|image(?::[^"]*)?)"/i, 'Unapproved absolute sharing metadata');
  const permitted = new Set(['twitter:card', 'twitter:title', 'twitter:description']);
  const seen = new Set();
  for (const [tag] of head.matchAll(/<meta\b[^>]*>/gi)) {
    const name = tag.match(/\s(?:name|property)\s*=\s*["'](twitter:[^"']+)["']/i)?.[1].toLowerCase();
    if (!name) continue;
    assert.ok(permitted.has(name) && !seen.has(name), 'Unexpected preview Twitter metadata: ' + name);
    seen.add(name);
    if (name === 'twitter:card') {
      assert.equal(tag.match(/\scontent\s*=\s*["']([^"']*)["']/i)?.[1], 'summary', 'Only text-summary Twitter cards are permitted');
    }
  }
}
