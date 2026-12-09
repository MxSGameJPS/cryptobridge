import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const read = path => readFile(new URL(path, import.meta.url), 'utf8');

test('Phase 1 disposition register covers every original finding without granting acceptance', async () => {
  const [claude, codex, source] = await Promise.all([
    read('../reviews/claude-opus.md'), read('../reviews/codex-astra.md'),
    read('../reviews/phase-1-dispositions.json')
  ]);
  const report = JSON.parse(source);
  const original = [...claude.matchAll(/^### (CB-\d{2})\b/gm), ...codex.matchAll(/^### (CX-\d{3})\b/gm)]
    .map(match => match[1]);
  assert.equal(original.length, 23);
  assert.deepEqual(report.findings.map(item => item.id), original);
  assert.equal(new Set(original).size, 23);
  for (const item of report.findings) {
    assert.ok(['bounded', 'partial'].includes(item.status));
    for (const key of ['probe', 'evidence', 'residual']) assert.ok(typeof item[key] === 'string' && item[key].trim());
    assert.equal(item.maintainerAcceptance, 'pending');
  }
  assert.equal(report.independentAcceptance, 'pending');
  assert.equal(report.phase2Authorized, false);
  assert.equal(report.publicationAuthorized, false);
  const replay = report.replay.claudeDiscovery;
  assert.equal(replay.passed + replay.partial + replay.failed, 71);
  assert.equal(new Set(replay.residualIds).size, replay.partial + replay.failed);
});

test('research-only register is linked online while packaged documentation remains local', async () => {
  const [readme, research, manifest] = await Promise.all([
    read('../README.md'), read('../doc/research.html'), read('../package.json')
  ]);
  assert.ok(readme.includes('[phase-1-dispositions.json](https://github.com/MxSGameJPS/CryptoBridge/blob/main/reviews/phase-1-dispositions.json)'));
  assert.ok(!readme.includes('](reviews/phase-1-dispositions.json)'));
  assert.ok(readme.includes('](doc/research.html#phase-1-dispositions)'));
  assert.ok(research.includes('id="phase-1-dispositions"'));
  const files = JSON.parse(manifest).files;
  assert.ok(files.includes('doc/'));
  assert.ok(!files.some(path => path === 'reviews' || path.startsWith('reviews/')));
});
