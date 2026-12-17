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

test('Latest readiness checkpoint preserves residual verdicts and pending acceptance', async () => {
  const [source, html, roadmap, probes] = await Promise.all([
    read('../reviews/phase-1-dispositions.json'), read('../doc/phase-1-readiness.html'),
    read('../doc/roadmap.html'), read('../reviews/claude-opus-evidence/discovery-probes.mjs')
  ]);
  const report = JSON.parse(source);
  const latest = report.latestReadiness;
  assert.match(latest.revision, /^[a-f0-9]{40}$/);
  assert.equal(latest.bounded, report.findings.filter(item => item.status === 'bounded').length);
  assert.equal(latest.partial, report.findings.filter(item => item.status === 'partial').length);
  assert.equal(latest.bounded + latest.partial, 23);
  for (const key of ['independentAcceptance', 'maintainerAcceptance']) assert.equal(latest[key], 'pending');
  for (const key of ['phase2Authorized', 'publicationAuthorized']) assert.equal(latest[key], false);
  for (const ci of [latest.branchCi, latest.packagedAncestor]) {
    assert.equal(ci.passedJobs, ci.requiredJobs);
    assert.ok(Number.isSafeInteger(ci.runId) && ci.runId > 0);
    assert.ok(html.includes('/actions/runs/' + ci.runId));
  }
  const { node22, node24 } = latest.branchCi;
  assert.equal(node22.failed + node24.failed, 0);
  assert.equal(node22.passed + node22.skipped, node24.passed + node24.skipped);
  const replay = report.replay.claudeDiscovery;
  assert.deepEqual(latest.residuals.map(item => item.id), replay.residualIds);
  assert.equal(latest.residuals.filter(item => item.verdict === 'PARTIAL').length, replay.partial);
  assert.equal(latest.residuals.filter(item => item.verdict === 'FAIL').length, replay.failed);
  for (const item of latest.residuals) {
    assert.ok(probes.includes("id: '" + item.id + "'"));
    assert.ok(report.findings.some(finding => finding.id === item.finding && finding.status === 'partial'));
    assert.equal(item.maintainerAcceptance, 'pending');
    assert.ok(item.recommendation.length > 0);
    assert.ok(html.includes('<th scope="row">' + item.id + '</th><td>' + item.verdict + '</td><td>' + item.category + '</td>'));
  }
  assert.ok(html.includes(latest.revision));
  assert.ok(roadmap.includes('phase-1-readiness.html#latest-readiness-checkpoint'));
});

test('Candidate acceptance records all original findings without granting approval', async () => {
  const [source, html, brief] = await Promise.all([
    read('../reviews/phase-1-dispositions.json'), read('../doc/phase-1-readiness.html'),
    read('../ai-validation/phase-1-review.md')
  ]);
  const report = JSON.parse(source);
  const candidate = report.candidateAcceptance;
  assert.match(candidate.revision, /^[a-f0-9]{40}$/);
  assert.deepEqual(candidate.findings.map(item => [item.id, item.engineeringStatus]),
    report.findings.map(item => [item.id, item.status]));
  assert.equal(candidate.findings.length, 23);
  assert.equal(candidate.maintainerAcceptance, 'pending');
  assert.equal(candidate.independentAcceptance, 'pending');
  assert.equal(candidate.publicationAuthorized, false);
  assert.equal(candidate.phase2Authorized, false);
  for (const item of candidate.findings) {
    assert.ok(['bounded-scope', 'scope-decision', 'security-review'].includes(item.category));
    assert.equal(item.maintainerAcceptance, 'pending');
    assert.equal(item.independentAcceptance, 'pending');
    assert.ok(item.recommendedDisposition.length > 0);
    assert.ok(html.includes('<th scope="row">' + item.id + '</th><td>' + item.engineeringStatus + '</td><td>' + item.category + '</td>'));
  }
  assert.ok(brief.includes(candidate.revision));
  assert.ok(brief.includes('not a professional security audit'));
  assert.ok(html.includes('/actions/runs/' + candidate.branchCi.runId));
});
