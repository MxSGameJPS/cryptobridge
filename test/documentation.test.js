import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, readdir, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { buildRuntimePackage } from '../scripts/runtime-package.js';
import { dirname, resolve, relative, isAbsolute, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const doc = resolve(root, 'doc');
const manifest = JSON.parse(await readFile(resolve(root, 'package.json'), 'utf8'));
const archiveIndex = JSON.parse(await readFile(resolve(root, 'instrucao/reuse-authorized-review-material.json'), 'utf8'));
const reviewedArchive = { entries: archiveIndex.rows.map(row => Object.fromEntries(archiveIndex.columns.map((key, index) => [key, row[index]]))) };
const reviewedArchivePaths = new Set(reviewedArchive.entries.map(entry => entry.path));
const pages = (await readdir(doc)).filter(name => name.endsWith('.html')).sort();
const source = new Map(await Promise.all(pages.map(async name => [name, await readFile(resolve(doc, name), 'utf8')])));

function links(html) {
  return [...html.matchAll(/\b(?:href|src)\s*=\s*["']([^"']+)["']/gi)].map(match => match[1]);
}

test('documentation pages have semantic landmarks and shared navigation', () => {
  assert.ok(pages.length >= 10);
  for (const [name, html] of source) {
    assert.match(html, /^\s*<!doctype html>/i, name);
    assert.match(html, /<html\s+lang="en"/i, name);
    assert.match(html, /<title>[^<]+<\/title>/i, name);
    assert.match(html, /<main\b[^>]*\bid="main"/i, name);
    assert.equal([...html.matchAll(/<h1\b/gi)].length, 1, name);
    assert.match(html, /<footer\b/i, name);
    assert.match(html, /<footer>[^<]*Saulo Pavanello[^<]*Founder and maintainer/i, name);
    assert.match(html, /lang="pt-BR"/i, name);
    const nav = html.match(/<nav\s+aria-label="Documentation">([\s\S]*?)<\/nav>/i);
    assert.ok(nav, name);
    assert.deepEqual(links(nav[1]).sort(), pages, name);
  }
});

test('documentation local links and fragment targets exist', async () => {
  for (const [name, html] of source) {
    for (const href of links(html)) {
      if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(href)) continue;
      const [target, fragment] = href.split('#');
      const path = resolve(dirname(resolve(doc, name)), decodeURIComponent(target || name));
      const rel = relative(root, path);
      assert.ok(rel !== '..' && !rel.startsWith('..' + (process.platform === 'win32' ? '\\' : '/')) && !isAbsolute(rel), name + ': ' + href);
      assert.ok((await stat(path)).isFile(), name + ': ' + href);
      if (fragment) {
        const body = await readFile(path, 'utf8');
        const ids = [...body.matchAll(/\bid\s*=\s*["']([^"']+)["']/gi)].map(match => match[1]);
        assert.ok(ids.includes(decodeURIComponent(fragment)), name + ': ' + href);
      }
    }
  }
});

test('documentation home agrees with package version, license and release status', () => {
  const home = source.get('index.html');
  assert.ok(home.includes('Toolkit source ' + manifest.version));
  assert.doesNotMatch(home, /Source candidate v0\.1\.2 is unpublished/);
  const readme = source.get('getting-started.html');
  assert.ok(readme.includes('cryptobridge-research@' + manifest.version));
  assert.ok(source.get('contributing.html').includes('id="toolkit-012-release"'));
  const headers = [...source].filter(([name]) => name !== 'runtime.html')
    .map(([name, html]) => [name, html.match(/<p class="brand">CryptoBridge <span>(?:Toolkit )?v([0-9.]+) /)?.[1]]);
  assert.ok(headers.length > 10);
  for (const [name, version] of headers) assert.equal(version, manifest.version, name);
  const archives = [...source.get('getting-started.html').matchAll(/cryptobridge-research-([0-9.]+)\.tgz/g)];
  assert.ok(archives.length);
  for (const [, version] of archives) assert.equal(version, manifest.version);
  assert.ok(home.includes(manifest.license));
  assert.equal(manifest.private, true);
  assert.match(home, /Toolkit 0\.1\.6 is published on npm; source manifests remain private/i);
  assert.doesNotMatch(home, /licensing is pending/i);
});

test('Phase 2 authorization is explicit and separate from release and continuation', async () => {
  const roadmap = source.get('roadmap.html');
  const home = source.get('index.html');
  const readme = await readFile(resolve(root, 'README.md'), 'utf8');
  const agents = await readFile(resolve(root, 'instrucao', 'AGENTS.md'), 'utf8');
  assert.match(roadmap, /id="phase-one-acceptance"/);
  assert.match(roadmap, /explicit authorization to begin Phase 2 from Saulo Pavanello/);
  assert.match(roadmap, /general instruction to continue does not constitute that authorization/);
  assert.match(roadmap, /autorização expressa de Saulo Pavanello para iniciar a Fase 2/);
  assert.match(home, /Starting Phase 2 requires separate explicit maintainer authorization/);
  assert.match(readme, /Phase 2 requires separate explicit authorization from Saulo Pavanello/);
  assert.match(agents, /general instruction to continue is not Phase 2 authorization/);
  assert.match(agents, /Authorization to publish npm is also a separate explicit decision/);
});

test('npm publication requires prior release-specific approval and private previews', async () => {
  const roadmap = source.get('roadmap.html');
  const agents = await readFile(resolve(root, 'instrucao', 'AGENTS.md'), 'utf8');
  const readme = await readFile(resolve(root, 'README.md'), 'utf8');
  assert.equal(manifest.private, true);
  assert.equal(manifest.publishConfig, undefined);
  assert.match(roadmap, /id="npm-publication-approval"/);
  assert.match(roadmap, /Before every npm publication, explicitly request approval from Saulo Pavanello/);
  assert.match(roadmap, /Antes de cada publicação no NPM, solicitar autorização expressa de Saulo Pavanello/);
  assert.match(agents, /Before every npm publication/);
  assert.match(agents, /Wait for his affirmative decision covering that specific release/);
  assert.match(readme, /Before every npm publication, explicitly request Saulo Pavanello's approval/);
  const workflowDir = resolve(root, '.github', 'workflows');
  for (const name of await readdir(workflowDir)) {
    if (!/\.ya?ml$/i.test(name)) continue;
    const workflow = await readFile(resolve(workflowDir, name), 'utf8');
    assert.doesNotMatch(workflow, /\b(?:npm|pnpm|bun)\s+publish\b|\byarn\s+(?:npm\s+)?publish\b|\b(?:NODE_AUTH_TOKEN|NPM_TOKEN)\b|\bid-token:\s*write\b|\bpackages:\s*write\b/i, name);
  }
});


test('research records each original review finding exactly once in its reconciliation section', () => {
  const research = source.get('research.html');
  const roadmap = source.get('roadmap.html');
  for (const [section, prefix, count] of [
    ['claude-acceptance-reconciliation', 'CB-', 16],
    ['codex-acceptance-reconciliation', 'CX-', 7]
  ]) {
    const start = research.indexOf('id="' + section + '"');
    assert.ok(start >= 0, section);
    const end = research.indexOf('<h2', start);
    const body = research.slice(start, end < 0 ? undefined : end);
    const ids = [...body.matchAll(/<h3>((?:CB|CX)-\d+)<\/h3>/g)].map(match => match[1]);
    assert.deepEqual(ids, Array.from({ length: count }, (_, index) =>
      prefix + String(index + 1).padStart(prefix === 'CB-' ? 2 : 3, '0')));
    assert.ok(roadmap.includes('research.html#' + section));
  }
});


test('current readiness checkpoint separates verified evidence from historical assessments', async () => {
  const report = JSON.parse(await readFile(resolve(root, 'reviews', 'phase-1-dispositions.json'), 'utf8'));
  const checkpoint = report.historicalVerifiedCheckpoint;
  const readiness = source.get('phase-1-readiness.html');
  assert.match(checkpoint.implementationRevision, /^[a-f0-9]{40}$/);
  assert.notEqual(checkpoint.implementationRevision, checkpoint.historicalResidualRegisterRevision);
  for (const ci of [checkpoint.mainCi, checkpoint.documentationCi]) {
    assert.equal(ci.passedJobs, ci.requiredJobs);
    assert.ok(readiness.includes('/actions/runs/' + ci.runId));
  }
  assert.ok(readiness.includes(checkpoint.implementationRevision));
  assert.ok(readiness.includes(checkpoint.historicalResidualRegisterRevision));
  assert.equal(checkpoint.independentAcceptance, 'pending');
  assert.equal(checkpoint.maintainerAcceptance, 'pending');
  assert.equal(checkpoint.publicationAuthorized, false);
  assert.equal(checkpoint.phase2Authorized, false);
  const readme = await readFile(resolve(root, 'README.md'), 'utf8');
  assert.ok(readme.length < 12000);
  assert.ok(source.get('roadmap.html').length < 20000);
  assert.ok(readiness.length < 35000);
  assert.ok(readme.includes(checkpoint.documentationReorganization.historicalRevision));
  assert.ok(source.get('roadmap.html').includes(checkpoint.documentationReorganization.historicalRevision));
});


test('technical documentation separates present contracts from pinned historical records', async () => {
  const report = JSON.parse(await readFile(resolve(root, 'reviews', 'phase-1-dispositions.json'), 'utf8'));
  const stage = report.historicalVerifiedCheckpoint.documentationReorganization.secondStage;
  for (const path of stage.scope) {
    const html = source.get(path.slice(4));
    assert.ok(html.includes('/blob/' + stage.historicalRevision + '/' + path));
    assert.ok(html.length < 65000, path);
  }
});


test('operator and Runtime documentation retains historical references without growing unbounded', async () => {
  const report = JSON.parse(await readFile(resolve(root, 'reviews', 'phase-1-dispositions.json'), 'utf8'));
  const stage = report.historicalVerifiedCheckpoint.documentationReorganization.thirdStage;
  for (const path of stage.scope) {
    const html = source.get(path.slice(4));
    assert.ok(html.includes('/blob/' + stage.historicalRevision + '/' + path));
    assert.ok(html.length < 40000, path);
  }
});


test('third-stage evidence and private reporting remain explicitly bounded', async () => {
  const report = JSON.parse(await readFile(resolve(root, 'reviews', 'phase-1-dispositions.json'), 'utf8'));
  const checkpoint = report.historicalVerifiedCheckpoint;
  const stage = checkpoint.documentationReorganization.thirdStage.validation;
  const readiness = source.get('phase-1-readiness.html');
  assert.equal(stage.passedJobs, stage.requiredJobs);
  assert.equal(checkpoint.historicalCheckpoint.documentationRevision, stage.revision);
  assert.ok(readiness.includes(stage.revision));
  assert.ok(readiness.includes('/actions/runs/' + stage.runId));
  assert.ok(readiness.includes('/actions/runs/' + stage.mainCi.runId));
  assert.ok(readiness.includes(checkpoint.latestMainPreview.runtimeSha256));
  assert.ok(readiness.includes(checkpoint.latestMainPreview.toolkitSha256));
  assert.equal(checkpoint.privateVulnerabilityReporting.status, 'not-verified');
  assert.equal(checkpoint.privateVulnerabilityReporting.currentMaintainerConfirmation.status, 'enabled-confirmed-by-maintainer');
  assert.equal(checkpoint.privateVulnerabilityReporting.currentMaintainerConfirmation.independentVerification, 'pending');
  assert.match(source.get('security.html'), /maintainer confirmed on 2026-12-10 that private vulnerability reporting is enabled/i);
  const security = await readFile(resolve(root, 'SECURITY.md'), 'utf8');
  assert.match(security, /doc\/security\.html#vulnerability-reporting/);
  assert.match(security, /maintainer confirmed on 2026-12-10 that private vulnerability reporting is enabled/i);
});


test('N-10 failed validation and archived checkpoints remain visible', async () => {
  const report = JSON.parse(await readFile(resolve(root, 'reviews', 'phase-1-dispositions.json'), 'utf8'));
  const checkpoint = report.historicalVerifiedCheckpoint;
  const failure = checkpoint.pendingN10.failedValidation;
  assert.equal(failure.passedJobs + failure.failedJobs, failure.requiredJobs);
  assert.equal(failure.packagePreview, 'skipped');
  assert.equal(checkpoint.pendingN10.firstStageValidation.passedJobs, 15);
  assert.equal(checkpoint.pendingN10.secondStage.validation.passedJobs, 15);
  assert.equal(checkpoint.pendingN10.thirdStage.validation.passedJobs, 15);
  assert.equal(checkpoint.pendingN10.thirdStage.status, 'validated-and-integrated');
  assert.equal(checkpoint.pendingN13.semanticLinesBefore, 2115);
  assert.ok(checkpoint.pendingN13.semanticLinesAfter < checkpoint.pendingN13.semanticLinesBefore);
  for (const path of checkpoint.documentationCheckpointArchive.paths.filter(path => path.startsWith('doc/'))) {
    const html = source.get(path.slice(4));
    assert.ok(html.includes('/actions/runs/' + failure.runId));
    assert.ok(html.includes('/blob/' + checkpoint.documentationCheckpointArchive.revision + '/' + path));
  }
});


test('N-12 failed validation remains recorded without claiming candidate acceptance', async () => {
  const report = JSON.parse(await readFile(resolve(root, 'reviews', 'phase-1-dispositions.json'), 'utf8'));
  const failure = report.historicalVerifiedCheckpoint.pendingN12.failedValidation;
  assert.equal(failure.passedJobs + failure.failedJobs, failure.requiredJobs);
  assert.equal(failure.packagePreview, 'skipped');
  assert.ok(source.get('phase-1-readiness.html').includes('/actions/runs/' + failure.runId));
});


test('second review reconciliation retains every finding and references original dispositions without upgrading acceptance', async () => {
  const report = JSON.parse(await readFile(resolve(root, 'reviews', 'phase-1-dispositions.json'), 'utf8'));
  const current = report.secondClaudeRemediation.currentDisposition;
  const ids = current.findings.map(item => item.id);
  assert.deepEqual(ids, Array.from({length:13}, (_,i) => 'N-' + String(i+1).padStart(2,'0')));
  const html = source.get('research.html');
  const start = html.indexOf('id="second-claude-dispositions"');
  assert.ok(start >= 0);
  const table = html.slice(start, html.indexOf('</section>', start));
  for (const item of current.findings) {
    assert.ok(table.includes(item.id + ' (' + item.priority + ')'));
    assert.equal(item.independentAcceptance, 'pending');
    assert.equal(item.maintainerAcceptance, 'pending');
    if (item.validation) assert.ok(table.includes('/actions/runs/' + item.validation.runId));
    for (const related of item.relatedOriginalFindings) {
      const original = report.findings.find(f => f.id === related);
      assert.ok(original?.relatedSecondReviewFindings.includes(item.id));
    }
  }
  assert.equal(current.findings.filter(f => f.status === 'bounded').length, 11);
  assert.equal(current.findings.find(f => f.id === 'N-07').status, 'maintainer-confirmed');
  assert.equal(report.thirdClaudeReview.privateReporting.independentVerification, 'pending');
  const maintenance = current.findings.find(f => f.id === 'N-13');
  assert.equal(maintenance.status, 'partial');
  assert.ok(table.includes('/actions/runs/' + maintenance.secondStageValidation.runId));
  assert.equal(report.historicalVerifiedCheckpoint.pendingN13.secondStage.validation.passedJobs, 15);
  assert.equal(report.historicalVerifiedCheckpoint.latestMainPreview.ci, 1593);
  assert.equal(report.historicalVerifiedCheckpoint.previousMainPreview.ci, 1589);
  assert.equal(report.thirdClaudeReview.verdict, 'conditional-technical-approval');
  const escape = report.thirdClaudeReview.findings.find(f => f.id === 'R3-01');
  assert.equal(escape.status, 'validated-and-integrated');
  assert.equal(escape.validation.passedJobs, escape.validation.requiredJobs);
  assert.equal(escape.validation.selfInventory.escapeFiles, 20);
  assert.equal(escape.validation.independentAcceptance, 'pending');
  assert.equal(escape.validation.mainPreview.status, 'passed');
  assert.ok(source.get('roadmap.html').includes('/actions/runs/' + escape.validation.runId));
  const recovery = report.thirdClaudeReview.findings.find(f => f.id === 'R3-02');
  assert.equal(recovery.status, 'validated-and-integrated-bounded');
  assert.equal(recovery.secondStageValidation.passedJobs, recovery.secondStageValidation.requiredJobs);
  assert.equal(recovery.secondStageValidation.e1Exit, 1);
  assert.equal(recovery.secondStageValidation.mainPreview.status, 'passed');
  assert.ok(source.get('roadmap.html').includes('/actions/runs/' + recovery.secondStageValidation.runId));
  assert.equal(recovery.firstStageValidation.passedJobs, recovery.firstStageValidation.requiredJobs);
  assert.equal(recovery.firstStageValidation.e4Exit, 1);
  assert.equal(recovery.firstStageValidation.mainPreview.status, 'passed');
  assert.equal(recovery.secondStageFailedValidation.passedJobs + recovery.secondStageFailedValidation.failedJobs,
    recovery.secondStageFailedValidation.requiredJobs);
  assert.equal(recovery.secondStageFailedValidation.packagePreview, 'skipped');
  assert.ok(source.get('roadmap.html').includes('/actions/runs/' + recovery.secondStageFailedValidation.runId));
  assert.ok(source.get('roadmap.html').includes('/actions/runs/' + recovery.firstStageValidation.runId));
  assert.equal(escape.failedValidation.passedJobs + escape.failedValidation.failedJobs, escape.failedValidation.requiredJobs);
  assert.equal(escape.failedValidation.packagePreview, 'skipped');
  assert.equal(escape.secondFailedValidation.passedJobs + escape.secondFailedValidation.failedJobs, escape.secondFailedValidation.requiredJobs);
  assert.equal(escape.secondFailedValidation.packagePreview, 'skipped');
  assert.equal(escape.secondFailedValidation.platformNodeCombinationsPassed, 6);
  assert.equal(escape.thirdFailedValidation.passedJobs + escape.thirdFailedValidation.failedJobs, escape.thirdFailedValidation.requiredJobs);
  assert.equal(escape.thirdFailedValidation.packagePreview, 'skipped');
  assert.equal(escape.thirdFailedValidation.codexReplay.failedCheck, 'CX-006:toolkit');
  assert.equal(escape.fourthFailedValidation.passedJobs + escape.fourthFailedValidation.failedJobs, escape.fourthFailedValidation.requiredJobs);
  assert.equal(escape.fourthFailedValidation.packagePreview, 'skipped');
  assert.equal(escape.fourthFailedValidation.codexReplay.passed, 41);
  assert.ok(source.get('roadmap.html').includes('/actions/runs/' + escape.fourthFailedValidation.runId));
  assert.ok(source.get('roadmap.html').includes('/actions/runs/' + escape.thirdFailedValidation.runId));
  const readme = await readFile(resolve(root, 'README.md'), 'utf8');
  assert.ok(readme.includes('/blob/' + report.thirdClaudeReview.reviewRecordRevision + '/reviews/claude-opus-fase1-r3.md'));
  assert.ok(!readme.includes('](reviews/claude-opus-fase1-r3.md)'));
  assert.ok(source.get('roadmap.html').includes('/actions/runs/' + escape.secondFailedValidation.runId));
  assert.ok(source.get('phase-1-readiness.html').includes('/actions/runs/' + escape.failedValidation.runId));
  assert.ok(source.get('roadmap.html').includes('/actions/runs/' + escape.failedValidation.runId));
  assert.equal(report.findings.filter(f => f.status === 'bounded').length, 11);
  assert.equal(report.findings.filter(f => f.status === 'partial').length, 12);
  assert.ok(source.get('roadmap.html').includes('research.html#second-claude-dispositions'));
});

test('R3-03 separates assessed, integrated and packaged revisions without upgrading acceptance', async () => {
  const report = JSON.parse(await readFile(resolve(root, 'reviews', 'phase-1-dispositions.json'), 'utf8'));
  const checkpoint = report.historicalVerifiedCheckpoint;
  const review = report.thirdClaudeReview;
  const recovery = review.findings.find(item => item.id === 'R3-02');
  const reconciliation = review.findings.find(item => item.id === 'R3-03');
  assert.equal(report.assessedRevision, review.reviewedRevision);
  assert.notEqual(report.historicalOriginalAssessment.assessedRevision, report.assessedRevision);
  assert.equal(report.packagedAncestor.revision, report.assessedRevision);
  assert.equal(report.packagedAncestor.runId, review.reviewCi.runId);
  assert.equal(checkpoint.implementationRevision, checkpoint.implementationValidation.revision);
  assert.equal(checkpoint.documentationRevision, checkpoint.documentationCi.revision);
  assert.equal(checkpoint.mainCi.revision, checkpoint.latestMainPreview.revision);
  assert.equal(checkpoint.mainCi.runId, checkpoint.latestMainPreview.runId);
  assert.equal(checkpoint.latestMainPreview.revision, checkpoint.implementationRevision);
  assert.notEqual(checkpoint.previousMainPreview.revision, checkpoint.implementationRevision);
  const failure = checkpoint.documentationConsolidationFailedValidation;
  assert.equal(failure.passedJobs + failure.failedJobs + failure.skippedJobs, failure.requiredJobs);
  assert.ok(source.get('roadmap.html').includes('/actions/runs/' + failure.runId));
  assert.notEqual(checkpoint.latestMainPreview.revision, checkpoint.documentationRevision);
  assert.equal(reconciliation.followupValidation.revision, checkpoint.documentationRevision);
  assert.equal(reconciliation.validation.passedJobs, reconciliation.validation.requiredJobs);
  assert.equal(reconciliation.validation.independentAcceptance, 'pending');
  assert.equal(recovery.thirdStageValidation.revision, checkpoint.reconciliationHistory.implementationRevision);
  assert.equal(recovery.thirdStageValidation.passedJobs, 15);
  assert.deepEqual(recovery.thirdStageValidation.bridgeOperations, ['generateKey', 'importKey', 'sign', 'verify']);
  assert.equal(recovery.thirdStageValidation.independentAcceptance, 'pending');
  assert.equal(reconciliation.status, 'validated-and-integrated-bounded');
  for (const name of ['index.html', 'roadmap.html', 'phase-1-readiness.html']) {
    const html = source.get(name);
    for (const revision of [report.assessedRevision, checkpoint.implementationRevision, checkpoint.documentationRevision, checkpoint.latestMainPreview.revision]) {
      assert.ok(html.includes(revision), name);
    }
    for (const digest of [report.packagedAncestor.toolkitSha256, checkpoint.latestMainPreview.toolkitSha256, checkpoint.latestMainPreview.runtimeSha256]) {
      assert.ok(html.includes(digest), name);
    }
  }
  for (const id of ['R3-04', 'R3-08', 'R3-10']) {
    const item = review.findings.find(f => f.id === id);
    assert.equal(item.validation.passedJobs, item.validation.requiredJobs);
    assert.equal(item.validation.independentAcceptance, 'pending');
  }
  assert.equal(checkpoint.independentAcceptance, 'pending');
  assert.equal(checkpoint.publicationAuthorized, false);
  assert.equal(checkpoint.phase2Authorized, false);
});

test('R5-05 distinguishes current verified preview from historical evidence', async () => {
  const report = JSON.parse(await readFile(resolve(root, 'reviews', 'phase-1-dispositions.json'), 'utf8'));
  const current = report.currentVerifiedCheckpoint.latestMainPreview;
  assert.ok(current.ci >= 1622);
  assert.equal(current.passedJobs, current.requiredJobs);
  assert.equal(report.historicalVerifiedCheckpoint.latestMainPreview.ci, 1593);
  assert.equal(report.fifthClaudeReview.historicalDispositions.length, 53);
  assert.equal(new Set(report.fifthClaudeReview.historicalDispositions.map(item => item.id)).size, 53);
  assert.deepEqual(report.fifthClaudeReview.findings.filter(item => item.required).map(item => item.id), ['R5-01']);
  for (const page of ['index.html', 'roadmap.html', 'phase-1-readiness.html']) {
    const html = source.get(page);
    assert.ok(html.includes('external-evaluations.html'));
    assert.ok(html.includes('/actions/runs/' + current.runId));
    assert.ok(!html.includes('Latest verified private preview: 21453383'));
    assert.ok(!html.includes('<h2>Current reconciliation checkpoint</h2>'));
  }
  const evaluations = source.get('external-evaluations.html');
  for (const value of [current.revision, current.toolkitSha256, current.runtimeSha256]) assert.ok(evaluations.includes(value));
  assert.ok(evaluations.includes('/actions/runs/' + current.runId));
  assert.ok(evaluations.includes('59'));
  assert.match(evaluations, /not a professional human security audit/);
  assert.match(evaluations, /could not be authenticated/);
});


test('README presents every HTML guide and accurately identifies the research preview', async () => {
  const readme = await readFile(resolve(root, 'README.md'), 'utf8');
  for (const page of pages) assert.ok(readme.includes('(doc/' + page + ')'), page);
  assert.match(readme, /Founder and maintainer/);
  assert.match(readme, /Both npm packages were published on 2026-12-14/i);
  assert.match(readme, /No professional human security audit or certification/);
  for (const technology of ['JavaScript', 'TypeScript', 'Node.js', 'Web Crypto', 'CycloneDX', 'MCP']) {
    assert.ok(readme.includes(technology), technology);
  }
});

test('scientific consolidation preserves all 59 finding identities and evidence boundaries', async () => {
  const report = JSON.parse(await readFile(resolve(root, 'reviews', 'phase-1-dispositions.json'), 'utf8'));
  const record = report.scientificConsolidation;
  const expected = [...report.fifthClaudeReview.historicalDispositions.map(item => item.id),
    ...report.targetedClaudeRevalidation.dispositions.map(item => item.id)];
  assert.equal(expected.length, 59);
  assert.equal(new Set(expected).size, 59);
  assert.deepEqual(record.entries.map(item => item.id), expected);
  for (const item of record.entries) {
    const origin = item.record.split('.').reduce((value, key) => value[key], report);
    assert.ok(origin.some(entry => entry.id === item.id), item.id);
    assert.ok(source.get('external-evaluations.html').includes('<td>' + item.id + '</td>'), item.id);
    if (item.internalFollowup) assert.equal(item.internalFollowup.independentReassessment, 'not-performed');
  }
  assert.equal(record.integration.mainCi.number, 1636);
  assert.equal(record.integration.mainCi.passedJobs, record.integration.mainCi.requiredJobs);
  assert.ok(report.currentVerifiedCheckpoint.latestMainPreview.ci >= record.integration.mainCi.number);
  const checkpoints = [];
  for (let entry = report.currentVerifiedCheckpoint; entry; entry = entry.previousVerifiedCheckpoint) {
    checkpoints.push(entry.latestMainPreview.ci);
  }
  assert.deepEqual(checkpoints.slice(-3), [1636, 1633, 1625]);
  const inventory = record.selfInventoryFollowup;
  assert.equal(inventory.configuredFindingLimit - inventory.findings, inventory.remainingFindingBudget);
  assert.equal(inventory.truncated, false);
  assert.equal(inventory.executionAuthorized, false);
  assert.equal(record.runtimeArchiveDelta.files.reduce((sum, item) => sum + item.unpackedBytes, 0), record.runtimeArchiveDelta.unpackedBytes);
  assert.equal(record.selfInventory.executionAuthorized, false);
  assert.equal(record.maintainerAcceptance, 'accepted-conditional');
  assert.equal(record.publicationAuthorized, false);
  assert.equal(record.phase2Authorized, false);
});

test('all guides load only the local documentation language controller', async () => {
  for (const [name, html] of source) {
    assert.deepEqual([...html.matchAll(/<script\b[^>]*\bsrc="([^"]+)"/g)].map(match => match[1]), ['language.js'], name);
    assert.ok(html.includes('<script defer src="language.js"></script>'), name);
  }
  const controller = await readFile(resolve(doc, 'language.js'), 'utf8');
  assert.doesNotMatch(controller, /\bfetch\s*\(|XMLHttpRequest|\.innerHTML\s*=/);
  assert.match(source.get('contributing.html'), /Automatic translation is not a reviewed technical edition/);
});

test('formal closure keeps validated baseline and maintainer decisions separate from publication', async () => {
  const report = JSON.parse(await readFile(resolve(root, 'reviews', 'phase-1-dispositions.json'), 'utf8'));
  const closure = report.phase1FormalClosure;
  const verification = report.scientificConsolidation.finalIntegratedVerification;
  const baseline = report.currentVerifiedCheckpoint.latestMainPreview;
  assert.equal(closure.baselineRevision, verification.revision);
  assert.equal(closure.baselineRevision, baseline.revision);
  assert.equal(closure.baselineTree, verification.tree);
  assert.equal(closure.baselineCi.passedJobs, closure.baselineCi.requiredJobs);
  assert.equal(closure.baselineCi.runId, baseline.runId);
  assert.equal(closure.status, 'maintainer-accepted-conditional-on-integration-and-ci');
  assert.equal(closure.maintainerAcceptance, 'accepted-conditional');
  assert.deepEqual(closure.residualDecisions.map(item => item.id), ['L01', 'L02', 'L03', 'L04', 'L05', 'L06', 'L07']);
  assert.ok(closure.residualDecisions.every(item => item.maintainerDecision === 'accepted-with-documented-disposition'));
  assert.deepEqual(closure.maintainerDecision.acceptedLimitations, closure.residualDecisions.map(item => item.id));
  assert.equal(closure.maintainerDecision.cryptographicSignatureVerified, false);
  assert.equal(closure.effectiveness.requireMainCi, true);
  assert.equal(closure.effectiveness.requiredMainJobs, 17);
  assert.equal(closure.maintainerDecision.publicationAuthorized, false);
  assert.equal(closure.maintainerDecision.phase2Authorized, false);
  assert.ok(source.get('external-evaluations.html').includes(closure.maintainerDecision.statement));
  assert.equal(closure.publicationAuthorized, false);
  assert.equal(closure.phase2Authorized, false);
  assert.equal(closure.professionalHumanAuditCompleted, false);
  assert.equal(verification.inventory.configuredFindingLimit - verification.inventory.findings, verification.inventory.remainingFindingBudget);
  assert.equal(verification.inventory.executionAuthorized, false);
  assert.ok(source.get('external-evaluations.html').includes('id="formal-closure"'));
  assert.ok(source.get('external-evaluations.html').includes(closure.scientificRecordUrl));
  assert.equal(report.documentationLanguages.translationQualityValidated, false);
});

test('private release preparation preserves closure evidence and revised release order', async () => {
  const report = JSON.parse(await readFile(resolve(root, 'reviews', 'phase-1-dispositions.json'), 'utf8'));
  const closure = report.phase1FormalClosure.effectiveRecord;
  const release = report.releasePreparation;
  assert.equal(closure.status, 'closed-research-preview');
  assert.equal(closure.passedJobs, closure.requiredJobs);
  assert.equal(closure.revision, release.baseRevision);
  assert.equal(closure.ci, release.baseCi);
  assert.equal(release.privateManifests, true);
  assert.equal(release.publicationAuthorized, false);
  assert.equal(release.phase2Authorized, false);
  assert.ok(release.approvedOrder.indexOf('registry-verification') < release.approvedOrder.indexOf('trilingual-vercel-launch-page'));
  assert.deepEqual(release.packages.map(item => item.name), [manifest.name, 'cryptobridge-runtime-research']);
  assert.ok(release.packages.every(item => item.version === '0.1.0' && item.registryAvailability === 'unverified'));
  assert.equal(manifest.private, true);
  assert.equal(manifest.publishConfig, undefined);
  assert.match(manifest.description, /Experimental/);
  assert.equal(manifest.homepage, 'https://github.com/MxSGameJPS/CryptoBridge#readme');
  assert.equal(manifest.bugs.url, 'https://github.com/MxSGameJPS/CryptoBridge/issues');
  assert.ok(source.get('contributing.html').includes('id="release-preparation"'));
  assert.ok(source.get('external-evaluations.html').includes(closure.recordUrl));
});

test('initial npm release evidence separates public artifacts from private CI previews', async () => {
  const release = JSON.parse(await readFile(resolve(root, 'reviews', 'npm-publication-0.1.0.json'), 'utf8'));
  assert.equal(release.status, 'published-and-consumer-smoke-tested');
  assert.equal(release.sourceCi.passedJobs, release.sourceCi.requiredJobs);
  assert.equal(release.sourceManifestsPrivate, manifest.private);
  assert.equal(release.futurePublicationAuthorized, false);
  assert.equal(release.phase2Authorized, false);
  assert.equal(release.independentRegistryVerification, false);
  assert.equal(release.professionalHumanAuditCompleted, false);
  assert.equal(release.fullPublicArtifactMatrixRerun, false);
  assert.deepEqual(release.residualLimitations, ['L01', 'L02', 'L03', 'L04', 'L05', 'L06', 'L07']);
  const guide = source.get('contributing.html');
  assert.ok(guide.includes('id="public-release"'));
  assert.ok(guide.includes(release.consumerRecord));
  assert.deepEqual(release.packages.map(item => item.name), [manifest.name, 'cryptobridge-runtime-research']);
  for (const item of release.packages) {
    assert.equal(item.version, '0.1.0');
    assert.equal(item.distTags.latest, item.version);
    assert.equal(item.distTags['research-preview'], item.version);
    assert.match(item.sha256, /^[a-f0-9]{64}$/);
    assert.match(item.integrity, /^sha512-/);
    assert.ok(guide.includes(item.sha256));
    assert.ok(guide.includes(item.integrity));
    assert.equal(item.registryMetadataIntegrityMatched, true);
    assert.equal(item.downloadSha256Matched, true);
    assert.equal(item.cleanInstallPassed, true);
    assert.equal(item.ed25519ValidSignaturePassed, true);
    assert.equal(item.ed25519ModifiedMessageRejected, true);
  }
  assert.deepEqual(release.packages[0].dependencies, manifest.dependencies);
  assert.deepEqual(release.packages[1].dependencies, {});
  assert.equal(release.toolkitCli.probeSuites, false);
  assert.equal(release.toolkitCli.suiteStates, 'unknown');
});


test('single-maintainer disclosure distinguishes review from independent approval', async () => {
  const readme = await readFile(resolve(root, 'README.md'), 'utf8');
  const contributing = source.get('contributing.html');
  assert.match(readme, /sole human maintainer/);
  assert.match(readme, /not independent human approval/);
  assert.ok(readme.includes('doc/contributing.html#single-maintainer-review'));
  assert.ok(contributing.includes('id="single-maintainer-review"'));
  assert.ok(contributing.includes('OSPS-QA-07.01'));
  assert.match(contributing, /maturity level 3/);
  assert.match(contributing, /Existing branch protections and mandatory automated checks remain in effect/);
});

test('contribution guidance records the two-PR limit and protected integration order', async () => {
  const agents = await readFile(resolve(root, 'instrucao', 'AGENTS.md'), 'utf8');
  const guide = source.get('contributing.html');
  assert.match(agents, /at most two open pull requests in this repository, including drafts/);
  assert.match(agents, /verify the resulting main CI/);
  assert.match(agents, /Do not create duplicate PRs, bypass failing checks/);
  assert.ok(guide.includes('id="pull-request-capacity"'));
  assert.match(guide, /at most two open pull requests, including drafts/);
});

test('archival branch cleanup preserves exact tips and does not claim integration', async () => {
  const agents = await readFile(resolve(root, 'instrucao', 'AGENTS.md'), 'utf8');
  const guide = source.get('contributing.html');
  for (const text of [agents, guide]) {
    assert.match(text, /verified local backup/);
    assert.match(text, /exact-tip lease/);
    assert.match(text, /retained.*archive/);
    assert.match(text, /unresolved review branch/);
  }
  assert.match(guide, /Archiving is not integration/);
});


test('recognition diagnostics preserve PR capacity and private release boundaries', async () => {
  const guide = source.get('contributing.html');
  assert.ok(guide.includes('id="supply-chain-recognition"'));
  assert.match(guide, /Automatic Dependabot version-update proposals are deferred/);
  assert.match(guide, /do not disable security alerts or security-update settings/);
  for (const name of ['scorecard.yml', 'recognition-diagnostics.yml']) {
    const workflow = await readFile(resolve(root, '.github', 'workflows', name), 'utf8');
    assert.match(workflow, /publish_results: false/);
    assert.doesNotMatch(workflow, /id-token:\\s*write/);
  }
});


test('incremental REUSE annotations only cover individually reviewed evidence and first-party paths', async () => {
  const reuse = await readFile(resolve(root, 'REUSE.toml'), 'utf8');
  const guide = source.get('contributing.html');
  assert.match(guide, /Incremental REUSE classification/);
  assert.match(guide, /not a legal provenance audit/);
  const paths = [...reuse.matchAll(/^\s*"([^"]+)"[,]?\s*$/gm)].map(match => match[1]);
  assert.ok(paths.includes('packages/bridge/webcrypto.js'));
  assert.ok(paths.includes('instrucao/AGENTS.md'));
  assert.ok(paths.includes('packages/core/read-source.js'));
  assert.ok(paths.includes('packages/reports/cbom-xml.js'));
  assert.ok(paths.includes('packages/migration/decision.js'));
  assert.equal(new Set(paths).size, paths.length, 'duplicate annotation path');
  const reviewedReferencePaths = new Set([
    'reference/agents/failed-worker.js',
    'reference/agents/modern-sdk-check.js',
    'reference/agents/modern-sdk-lock.js',
    'reference/agents/modern-sdk-package.json',
    'reference/agents/oversized-worker.js',
    'reference/agents/sdk-check.js',
    'reference/agents/sdk-lock.js',
    'reference/agents/sdk-package.json',
    'reference/agents/stalled-worker.js',
    'reference/browser-candidate/package.json',
    'reference/website-webkit/package.json',
    'reference/browser/checks.js',
    'reference/browser/generation-parameters.js',
    'reference/browser/generation.js',
    'reference/browser/identity.js',
    'reference/browser/outcomes.js',
    'reference/browser/package.json',
    'reference/browser/patched-gate.js',
    'reference/browser/research-summary.js',
    'reference/browser/webkitgtk.Dockerfile',
    'reference/fuzz/package.json',
    'reference/fuzz/properties.js',
    'reference/pq/package.json',
    'reference/schema/package.json',
    'reference/browser/fixed-width-ed25519.json',
    'reference/validation-inputs.json',
    'reference/agents/modern-sdk-package-lock.json',
    'reference/agents/sdk-package-lock.json',
    'reference/browser/package-lock.json',
    'reference/browser-candidate/package-lock.json',
    'reference/website-webkit/package-lock.json',
    'reference/fuzz/package-lock.json',
    'reference/pq/package-lock.json',
    'reference/schema/package-lock.json',
    'reference/browser/webkit-parameters-3.json',
    'reference/browser/webkit-research-1.json',
    'reference/browser/webkit-research-2.json',
    'reference/browser/webkitgtk-ci-1394.json',
    'reference/browser/webkitgtk-research-2.json'
  ]);
  for (const path of reviewedReferencePaths) assert.ok(paths.includes(path), 'Missing reviewed reference annotation: ' + path);
  const reviewedPortalRecords = new Set([
    'website/evidence/hosted-validation-2026-12-14.json',
    'website/evidence/hosted-validation-2026-12-15.json',
    'website/evidence/official-review-2026-12-15.json',
    'website/evidence/public-launch-2026-12-15.json'
  ]);
  for (const path of reviewedPortalRecords) assert.ok(paths.includes(path), 'Missing reviewed portal record: ' + path);
  const reviewedTypeFixtures = new Set(['test/fixtures/runtime-types.mts.txt', 'test/fixtures/webcrypto-types.mts.txt']);
  for (const path of reviewedTypeFixtures) assert.ok(paths.includes(path));
  for (const path of paths) {
    assert.doesNotMatch(path, /[*?]/);
    if (path.startsWith('reviews/')) assert.ok(['reviews/npm-publication-0.1.0.json','reviews/osps-public-0.1.0/portal-sbom-adoption.json'].includes(path) || reviewedArchivePaths.has(path), 'Unreviewed archive annotation: ' + path);
    if (path.startsWith('website/evidence/')) assert.ok(reviewedPortalRecords.has(path), 'Unreviewed portal record: ' + path);
    if (path.startsWith('reference/')) assert.ok(reviewedReferencePaths.has(path), 'Unreviewed reference annotation: ' + path);
    if (/^(?:test|tests)\/fixtures\//.test(path)) assert.ok(reviewedTypeFixtures.has(path), 'Unreviewed test fixture: ' + path);
    else if (/^(?:test|tests)\//.test(path)) assert.match(path, /\.test\.js$/);
    await readFile(resolve(root, path));
  }
});


test('recognition annotations cover the current package source tree without globs', async () => {
  const reuse = await readFile(resolve(root, 'REUSE.toml'), 'utf8');
  const paths = new Set([...reuse.matchAll(/^\s*"([^"]+)"[,]?\s*$/gm)].map(match => match[1]));
  const names = await readdir(resolve(root, 'packages'), { recursive: true });
  for (const name of names.filter(name => /\.(?:js|d\.ts)$/.test(name))) {
    const path = 'packages/' + name.split(sep).join('/');
    assert.ok(paths.has(path), 'Missing explicit source annotation: ' + path);
  }
  const provenance = await readFile(resolve(root, 'instrucao', 'reuse-provenance.md'), 'utf8');
  assert.match(provenance, /Identity is not a license grant/);
  assert.match(provenance, /No historical files are reclassified/);
  const codeql = await readFile(resolve(root, '.github', 'workflows', 'codeql.yml'), 'utf8');
  assert.match(codeql, /\npermissions:\n  contents: read\n\njobs:/);
  assert.match(codeql, /\n    permissions:\n      contents: read\n      security-events: write\n      actions: read\n/);
  assert.equal((codeql.match(/security-events: write/g) ?? []).length, 1);
});


test('schema reference pins reviewed fast-uri remediation without changing Ajv', async () => {
  const manifest = JSON.parse(await readFile(resolve(root, 'reference/schema/package.json'), 'utf8'));
  const lock = JSON.parse(await readFile(resolve(root, 'reference/schema/package-lock.json'), 'utf8'));
  assert.equal(manifest.private, true);
  assert.equal(manifest.dependencies.ajv, '8.20.0');
  assert.equal(manifest.overrides['fast-uri'], '3.1.9');
  const entry = lock.packages['node_modules/fast-uri'];
  assert.equal(entry.version, '3.1.9');
  assert.equal(entry.resolved, 'https://registry.npmjs.org/fast-uri/-/fast-uri-3.1.9.tgz');
  assert.equal(entry.integrity, 'sha512-hS/0Wt3Ya043oKXs0sIxrMpKQITXhMLIrVAKKXi4gozGC9v7YRWVnXIZzjNPTO02M9BdxLCWqK1yRXgNziVyJQ==');
});

test('property tests use an isolated, exact two-package lock and audit before execution', async t => {
  const manifest = JSON.parse(await readFile(resolve(root, 'reference/fuzz/package.json'), 'utf8'));
  const lock = JSON.parse(await readFile(resolve(root, 'reference/fuzz/package-lock.json'), 'utf8'));
  assert.equal(manifest.private, true);
  assert.deepEqual(manifest.devDependencies, { 'fast-check': '4.11.0' });
  assert.deepEqual(manifest.overrides, { 'pure-rand': '8.4.2' });
  assert.deepEqual(Object.keys(lock.packages).sort(), ['', 'node_modules/fast-check', 'node_modules/pure-rand']);
  assert.equal(lock.packages['node_modules/fast-check'].integrity, 'sha512-V4Uc238rhQOdQlc+Gz7JG6SGBtrWnWL8d/6RyiBeCMcNKMhF6DZ0KkAVHJSyNV5r4lA0PmIpZ6iRpTVoz4qjoA==');
  assert.equal(lock.packages['node_modules/pure-rand'].integrity, 'sha512-vvuOGgcuPJAirlHvuQw1TrOiw7ptaIXXmIbNuiNOY6lNGJJH49PQ1Kj4nd783nPdQhQdicgOjVI2yI/9BD6/Ng==');
  const rootManifest = JSON.parse(await readFile(resolve(root, 'package.json'), 'utf8'));
  const temp = await mkdtemp(resolve(tmpdir(), 'cb-property-runtime-'));
  t.after(() => rm(temp, { recursive: true, force: true }));
  const runtimeManifest = await buildRuntimePackage(resolve(temp, 'runtime'));
  for (const item of [rootManifest, runtimeManifest]) {
    for (const scope of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
      assert.equal(Object.hasOwn(item[scope] ?? {}, 'fast-check'), false);
      assert.equal(Object.hasOwn(item[scope] ?? {}, 'pure-rand'), false);
    }
  }
  const workflow = await readFile(resolve(root, '.github/workflows/ci.yml'), 'utf8');
  assert.match(workflow, /cd reference\/fuzz\n\s+npm audit --package-lock-only --include=dev --audit-level=low[^\n]*\n\s+npm ci --ignore-scripts[^\n]*\n\s+git diff --exit-code -- package-lock\.json\n\s+node --test properties\.js/);
});

test('npm 12 preview pins the bootstrap archive before extraction or execution', async () => {
  const script = await readFile(resolve(root, 'scripts/preview-npm12.sh'), 'utf8');
  const digest = 'a2f98d4517bbe89bdca7513a88e78f43a1fd66be1730eaea81f69e18d86d46f3f75d29762e8fdaf42d4de7f8d194b2ebb2a09e9bfa268067591e96796baca7d5';
  assert.ok(script.includes("npm_integrity='" + digest + "'"));
  const config=JSON.parse(await readFile(resolve(root,'scripts/toolchain-candidate/npm-inputs.json'),'utf8'));
  assert.equal(config.npm.sha512,digest);
  assert.equal(config.npm.url,'https://registry.npmjs.org/npm/-/npm-12.2.3.tgz');
  const build=script.indexOf('build-npm.py');
  const intelligence=script.indexOf('check-intelligence.mjs');
  const contracts=script.indexOf('check-npm-contracts.mjs');
  const execute=script.indexOf('npm12()');
  assert.ok(build>=0 && build<intelligence && intelligence<contracts && contracts<execute);
  assert.match(script,/set -euo pipefail/);
  assert.doesNotMatch(script,/tar -xzf|curl --fail/);
  assert.doesNotMatch(script, /npm install[^\n]*npm@12\.2\.3/);
});

test('typed consumer uses verified local archives and offline installation', async () => {
  const script = await readFile(resolve(root, 'scripts/preview-typed-consumer.sh'), 'utf8');
  const workflow = await readFile(resolve(root, '.github/workflows/ci.yml'), 'utf8');
  assert.match(workflow, /bash "\$GITHUB_WORKSPACE\/scripts\/preview-typed-consumer\.sh"/);
  assert.doesNotMatch(workflow, /npm install[^\n]*@types\/node@22\.15\.3/);
  assert.match(script, /sha512-lX7HFZeHf4QG\/J7tBZqrCAXwz9J5RD56Y6MpP0eJkka8p\+K0RY\/yBTW7CYFJ4VGCclxqOLKmiGP5juQc6MKgcw==/);
  assert.match(script, /sha512-iwDZqg0QAGrg9Rav5H4n0M64c3mkR59cJ6wQp\+7C4nI0gsmExaedaYLNO44eT4AtBBwjbTiGPMlt2Md0T9H9JQ==/);
  assert.match(script, /verify_archive "\$2" "\$3"/);
  const install = script.indexOf('npm install --prefix "$consumer" --offline --ignore-scripts');
  for (const step of ['verify_archive "$toolkit"', 'verify_archive "$runtime"', 'verify_archive "$parser"', "fetch_archive 'https://registry.npmjs.org/@types/node/", "fetch_archive 'https://registry.npmjs.org/undici-types/"]) {
    const index = script.indexOf(step);
    assert.ok(index >= 0 && index < install, step);
  }
  assert.match(script, /assert\.equal\(entry\.integrity, integrity\)/);
  assert.match(script, /typed-consumer-integrity\.json/);
});

test('CodeQL write permissions are limited to the analysis job', async () => {
  const codeql = await readFile(resolve(root, '.github', 'workflows', 'codeql.yml'), 'utf8');
  assert.match(codeql, /\npermissions:\n  contents: read\n\njobs:/);
  assert.match(codeql, /\n    permissions:\n      contents: read\n      security-events: write\n      actions: read\n/);
  assert.equal((codeql.match(/security-events: write/g) ?? []).length, 1);
});


test('corrective publication records the exact public artifact separately from private previews', async () => {
  const guide = source.get('contributing.html');
  const readme = await readFile(resolve(root, 'README.md'), 'utf8');
  assert.ok(guide.includes('id="corrective-publication"'));
  for (const digest of ['8852a79789e479356c0f105926d03bd2129bc3138060788eafd42179ba0b20cb','sha512-3vMMFuiVD49Dl61ih6E9TIl1RAs1LMr/QnrYgX30vFd4fgqJBhRH+6AhyoMZ/3NNV6oy0Cr2dLL2G+UWL5oRsw==','08f8dba28f6142fc3f860b03eaf0ce2d421b8a72054adc0ab3616e4512e5c5b3']) assert.ok(guide.includes(digest));
  assert.match(readme, /cryptobridge-research@0\.1\.1/);
  assert.match(readme, /npm install --save-exact --ignore-scripts cryptobridge-research@0\.1\.7/);
  assert.match(readme, /doc\/contributing\.html#toolkit-012-release/);
  // EN: The packed README is immutable, so it must never call its own version unpublished.
  // ES: El README empaquetado es inmutable; no debe declarar su propia versión como no publicada.
  // PT: O README empacotado é imutável; não pode declarar a própria versão como não publicada.
  assert.doesNotMatch(readme, /remains private and unpublished|not (?:yet )?published/i);
  assert.ok(readme.includes('This README ships with Toolkit ' + manifest.version));
  assert.match(readme, /cryptobridge-runtime-research@0\.1\.0/);
  assert.equal(manifest.private, true);
});

test('public corrective Toolkit smoke evidence distinguishes registry observations from source CI', async () => {
  const guide = source.get('contributing.html');
  const section = guide.split('id="public-toolkit-smoke-011"')[1]?.split('</section>')[0];
  assert.ok(section);
  for (const expected of ['Node 24.24.0', 'npm 11.21.3', 'cryptobridge-research@0.1.1', '132 files', '951905 bytes', 'seven declared package exports', 'exit 0', 'exited 2', 'not a rerun', 'independent signature verification']) assert.ok(section.includes(expected), expected);
  const readme = await readFile(resolve(root, 'README.md'), 'utf8');
  assert.ok(readme.includes('doc/contributing.html#public-toolkit-smoke-011'));
  const record = JSON.parse(await readFile(resolve(root, 'instrucao/public-toolkit-smoke-011.json'), 'utf8'));
  assert.equal(record.archive.sha256, '8852a79789e479356c0f105926d03bd2129bc3138060788eafd42179ba0b20cb');
  assert.equal(record.archive.integrity, record.install.lock.packages['node_modules/cryptobridge-research'].integrity);
  assert.equal(record.archive.installedFileCount, 132);
  assert.equal(record.imports.passed.length, 7);
  assert.equal(record.scan.exitCode, 0);
  assert.equal(record.scan.missingManifest.exitCode, 2);
  assert.ok(record.scan.report.operations.some(item => item.algorithm === 'SHA-256' && item.method === 'createHash'));
  assert.deepEqual(record.scan.report.inventory.warnings, []);
  assert.ok(record.scan.missingManifest.report.inventory.warnings.includes('No root package.json'));
  for (const key of ['independentSignatureVerified', 'registryProvenanceVerified', 'fullPublicMatrixVerified', 'publicationAuthorized']) assert.equal(record[key], false);
});

test('reviewed synthetic regressions and separately licensed vector data are annotated', async () => {
  const reuse = await readFile(resolve(root, 'REUSE.toml'), 'utf8');
  const paths = new Set([...reuse.matchAll(/^\s*"([^"]+)"[,]?\s*$/gm)].map(match => match[1]));
  for (const path of ["test/adversarial-regressions.test.js","test/review-import-residuals.test.js","test/review-residuals.test.js"]) assert.ok(paths.has(path));
  assert.ok(paths.has('tests/vectors.test.js'));
  assert.ok(paths.has('scripts/revalidate-claude.js'));
  assert.ok(paths.has('scripts/revalidate-codex.js'));
  assert.ok(source.get('contributing.html').includes('id="synthetic-regression-provenance"'));
});

test('replay and artwork annotations keep external vector terms separate', async () => {
  const read = path => readFile(resolve(root, path), 'utf8');
  const annotations = await read('REUSE.toml');
  const record = await read('instrucao/reuse-provenance.md');
  const paths = new Set([...annotations.matchAll(/^\s*"([^"]+)",?\s*$/gm)].map(match => match[1]));
  for (const path of [
    'scripts/claude-cli-bridge-check.js', 'test/claude-cli-bridge-check.test.js',
    'test/phase1-dispositions.test.js', 'test/r5-import-equals.test.js',
    'website/public/icon.svg', 'website/design/share-card.svg', 'website/public/share-card.png'
  ]) {
    assert.ok(paths.has(path), path);
    assert.ok(record.includes('| `' + path + '` |'), path);
  }
  assert.equal(paths.has('tests/vectors.test.js'), true);
  assert.ok(source.get('contributing.html').includes('id="replay-artwork-provenance"'));
  const card = await stat(resolve(root, 'website/public/share-card.png'));
  assert.ok((await read('website/README.md')).includes('(' + card.size.toLocaleString('en-US') + ' bytes)'));
});


test('structured metadata and regression annotations are bound to individually reviewed bytes', async () => {
  const read = path => readFile(resolve(root, path), 'utf8');
  const reuse = await read('REUSE.toml');
  const annotated = new Set([...reuse.matchAll(/^\s*"([^"]+)"[,]?\s*$/gm)].map(match => match[1]));
  const record = await read('instrucao/reuse-provenance.md');
  const section = record.split('## Individually reviewed dependency metadata, structured records and synthetic regressions — 2026-12-18')[1];
  assert.ok(section);
  const reviewed = new Map([...section.split('## Mixed replay follow-up')[0].matchAll(/^\| `([^`]+)` \| `[a-f0-9]{40}` \| `([a-f0-9]{64})` \|/gm)].map(match => [match[1], match[2]]));
  const expected = [
    '.github/semgrep-requirements.txt',
    'reference/agents/modern-sdk-package-lock.json',
    'reference/agents/sdk-package-lock.json',
    'reference/browser/package-lock.json',
    'reference/browser-candidate/package-lock.json',
    'reference/fuzz/package-lock.json',
    'reference/pq/package-lock.json',
    'reference/schema/package-lock.json',
    'website/package-lock.json',
    'reference/browser/webkit-parameters-3.json',
    'reference/browser/webkit-research-1.json',
    'reference/browser/webkit-research-2.json',
    'reference/browser/webkitgtk-ci-1394.json',
    'reference/browser/webkitgtk-research-2.json',
    'website/evidence/hosted-validation-2026-12-14.json',
    'website/evidence/hosted-validation-2026-12-15.json',
    'website/evidence/official-review-2026-12-15.json',
    'website/evidence/public-launch-2026-12-15.json',
    'test/claude-phase1-p0.test.js',
    'test/codex-priority-remediation.test.js'
  ];
  assert.deepEqual([...reviewed.keys()].sort(), expected.slice().sort());
  for (const path of expected) {
    assert.ok(annotated.has(path), path);
    const bytes = await readFile(resolve(root, path));
    assert.equal(createHash('sha256').update(bytes).digest('hex'), reviewed.get(path), 'Provenance review required: ' + path);
  }
  for (const path of ['tests/vectors.test.js']) {
    assert.ok(annotated.has(path), 'Mixed-origin material has separately documented licenses: ' + path);
  }
  assert.ok(source.get('contributing.html').includes('id="structured-metadata-provenance"'));
});

test('mixed-source reviews distinguish project artifacts from separately licensed material', async () => {
  const reuse = await readFile(resolve(root, 'REUSE.toml'), 'utf8');
  const annotated = new Set([...reuse.matchAll(/^\s*"([^"]+)"[,]?\s*$/gm)].map(match => match[1]));
  const record = await readFile(resolve(root, 'instrucao/reuse-provenance.md'), 'utf8');
  const section = record.split('## Mixed replay follow-up and first archived project record — 2026-12-18')[1];
  assert.ok(section);
  const reviewed = new Map([...section.matchAll(/^\| `([^`]+)` \| `[a-f0-9]{40}` \| `([a-f0-9]{64})` \|/gm)].map(match => [match[1], match[2]]));
  const expected = ['reviews/npm-publication-0.1.0.json', 'reviews/osps-public-0.1.0/portal-sbom-adoption.json', 'scripts/revalidate-codex.js'];
  assert.deepEqual([...reviewed.keys()].sort(), expected);
  assert.deepEqual([...annotated].filter(path => path.startsWith('reviews/')).sort(), [...expected.filter(path=>path.startsWith('reviews/')), ...[...reviewedArchivePaths].filter(path => path.startsWith('reviews/'))].sort());
  for (const path of expected) {
    assert.ok(annotated.has(path), path);
    const bytes = await readFile(resolve(root, path));
    assert.equal(createHash('sha256').update(bytes).digest('hex'), reviewed.get(path), 'Provenance review required: ' + path);
  }
  for (const path of ['tests/vectors.test.js']) assert.ok(annotated.has(path), path);
  assert.match(section, /RFC 8032 section 7\.1/);
  assert.match(section, /TLP 5\.0/);
  assert.ok(source.get('contributing.html').includes('id="mixed-replay-provenance"'));
});


test('authorized historical review annotations are explicit and bound to reviewed bytes', async () => {
  const reuse = await readFile(resolve(root, 'REUSE.toml'), 'utf8');
  const annotated = new Set([...reuse.matchAll(/^\s*"([^"]+)"[,]?\s*$/gm)].map(match => match[1]));
  assert.equal(archiveIndex.schemaVersion, 2);
  assert.deepEqual(archiveIndex.columns, ['path', 'sha256', 'gitBlob', 'report', 'importRevision', 'kind', 'basis']);
  assert.ok(archiveIndex.rows.every(row => row.length === archiveIndex.columns.length));
  assert.equal(reviewedArchive.entries.length, 800);
  assert.equal(reviewedArchivePaths.size, 800);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'original-report').length, 7);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'synthetic-fixture').length, 294);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'revalidation-fixture').length, 106);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'generated-fixture').length, 9);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'generator').length, 2);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'original-reproduction-guide').length, 1);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'generated-analysis-report').length, 100);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'generated-project-record').length, 31);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'original-probe').length, 53);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'recorded-observation').length, 111);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'structured-observation').length, 60);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'historical-cbom-xml').length, 3);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'checksum-record').length, 7);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'archive-integration-guide').length, 3);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'project-review-record').length, 6);
  assert.equal(reviewedArchive.entries.filter(entry => entry.kind === 'replay-adapter').length, 1);
  for (const kind of ['mixed-vector-test', 'mixed-font-document', 'mixed-delivery-archive', 'mixed-windows-font-document', 'bibliographic-observation', 'reproduction-archive']) assert.equal(reviewedArchive.entries.filter(entry => entry.kind === kind).length, 1);
  for (const entry of reviewedArchive.entries) {
    assert.ok(annotated.has(entry.path), entry.path);
    if (entry.kind === 'generated-analysis-report' || entry.kind === 'generated-project-record') {
      assert.match(entry.path, /^reviews\/(?:claude-opus-fase1-r[345](?:-revalidacao)?-evidence|codex-fase1\/avaliacao-fase-1\/evidencias)\/.+\.json(?:\.txt)?$/);
      assert.ok(!entry.path.includes('/fixtures/'));
    } else if (entry.kind === 'original-probe') {
      assert.match(entry.path, /^reviews\/(?:claude-opus(?:-fase1(?:-r[345](?:-revalidacao)?)?)?-evidence\/.+\.(?:mjs|ts|sh|diff)|codex-astra-evidence\/[^/]+\.(?:mjs|py|sh)|codex-fase1\/avaliacao-fase-1\/[^/]+\.(?:mjs|py|sh))$/);
      assert.ok(!entry.path.includes('/fixtures/'));
    } else if (entry.kind === 'recorded-observation') {
      assert.match(entry.path, /^reviews\/(?:claude-opus-fase1(?:-r[345](?:-revalidacao)?)?-evidence|codex-fase1\/avaliacao-fase-1\/evidencias)\/.+\.(?:txt|log)$/);
    } else if (entry.kind === 'structured-observation') {
      assert.match(entry.path, /^reviews\/(?:codex-fase1\/avaliacao-fase-1\/evidencias|claude-opus-fase1-r[45](?:-revalidacao)?-evidence|codex-astra-evidence)\/(?:.+\.json(?:\.txt)?|replay\/(?:benchmark|escala|lab|p08|worker)\.txt)$/);
    } else if (entry.kind === 'project-review-record') {
      assert.match(entry.path, /^reviews\/(?:claude-opus-remediation\.md|codex-astra(?:-remediation)?\.md|phase-1-dispositions\.json|security-analysis\/2026-12-15-(?:recheck|triage)\.json)$/);
    } else if (entry.kind === 'mixed-vector-test') {
      assert.equal(entry.path, 'tests/vectors.test.js');
      assert.match(reuse, /"Apache-2.0 AND CC0-1.0"/);
    } else if (entry.kind === 'mixed-font-document' || entry.kind === 'mixed-delivery-archive') {
      assert.equal(entry.path, entry.kind === 'mixed-font-document' ? 'reviews/codex-fase1/avaliacao-fase-1/parecer.pdf' : 'reviews/codex-fase1/avaliacao-cryptobridge-7e8502a.zip');
      assert.match(reuse, /"Apache-2.0 AND OFL-1.1 AND LicenseRef-DejaVu-2.37"/);
    } else if (entry.kind === 'mixed-windows-font-document') {
      assert.equal(entry.path, 'reviews/claude-opus-fase1-r5.pdf');
      assert.match(reuse, /"Apache-2.0 AND LicenseRef-Microsoft-Document-Embedding"/);
    } else if (entry.kind === 'bibliographic-observation' || entry.kind === 'reproduction-archive') {
      assert.equal(entry.path, entry.kind === 'bibliographic-observation' ? 'reviews/codex-astra-evidence/fontes.json' : 'reviews/codex-astra-evidence/repeticao.zip');
    } else if (entry.kind === 'replay-adapter') {
      assert.equal(entry.path, 'scripts/revalidate-claude.js');
    } else if (entry.kind === 'historical-cbom-xml') {
      assert.match(entry.path, /^reviews\/codex-fase1\/avaliacao-fase-1\/evidencias\/(?:auto\/cryptobridge-cbom|codex(?:22|24)\/cbom)\.xml$/);
    } else if (entry.kind === 'checksum-record') {
      assert.match(entry.path, /^reviews\/(?:codex-fase1\/avaliacao-fase-1\/(?:evidencias\/preview\/)?|claude-opus-fase1-r[45](?:-revalidacao)?-evidence\/(?:ci\/)?)SHA256SUMS$/);
    } else if (entry.kind === 'archive-integration-guide') {
      assert.match(entry.path, /^reviews\/(?:codex-fase1\/README|codex-astra-evidence\/(?:README|etapa-a))\.md$/);
    } else assert.match(entry.path, /^reviews\/claude-opus(?:-fase1(?:-r[345](?:-revalidacao)?)?)?\.md$|^reviews\/claude-opus-fase1-r[345](?:-revalidacao)?-evidence\/fixtures\/|^reviews\/claude-opus-fase1-r5(?:-revalidacao)?-evidence\/probes\/make(?:3|-variantes)\.mjs$|^reviews\/codex-fase1\/avaliacao-fase-1\/(?:parecer|README)\.md$/);
    assert.match(entry.importRevision, /^[a-f0-9]{40}$/);
    const bytes = await readFile(resolve(root, entry.path));
    assert.equal(createHash('sha256').update(bytes).digest('hex'), entry.sha256, 'Provenance review required: ' + entry.path);
    assert.equal(createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex'), entry.gitBlob);
    if (entry.kind.startsWith('generated-') && entry.kind !== 'generated-fixture') {
      const record = JSON.parse(bytes.toString('utf8'));
      assert.ok(record && typeof record === 'object' && !Array.isArray(record));
      if (entry.kind === 'generated-analysis-report') assert.ok(record.bomFormat === 'CycloneDX' || (record.scannerVersion && Array.isArray(record.findings) && Array.isArray(record.operations)));
    }
    if (entry.kind === 'structured-observation') {
      const record = JSON.parse(bytes.toString('utf8'));
      assert.ok(record && typeof record === 'object');
    }
    if (entry.kind === 'historical-cbom-xml') {
      const [, rootElement] = bytes.toString('utf8').split(/\r?\n/, 3);
      assert.equal(rootElement, '<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">');
    }
    if (entry.kind === 'checksum-record') assert.ok(bytes.toString('utf8').trim().split(/\r?\n/).every(line => /^[a-f0-9]{64} [ *].+$/.test(line)));
    if (entry.kind === 'synthetic-fixture') assert.ok(!bytes.toString('utf8').startsWith('"use strict";'));
  }
  for (const license of ['CC0-1.0', 'OFL-1.1', 'LicenseRef-DejaVu-2.37', 'LicenseRef-Microsoft-Document-Embedding']) {
    assert.ok((await readFile(resolve(root, 'LICENSES', license + '.txt'), 'utf8')).length > 100);
  }
  assert.ok(annotated.has('instrucao/reuse-authorized-review-material.json'));
  assert.ok(source.get('contributing.html').includes('id="authorized-review-material"'));
});


test('required SCA enforcement evidence separates technical validation from independent review', () => {
  const supply = source.get('openssf-supply-chain.html');
  const contributing = source.get('contributing.html');
  assert.ok(supply.includes('id="required-sca-verification"'));
  for (const id of ['7859406403', '7859671410', '7859680547', '50434035642', '50434757752']) assert.ok(supply.includes(id));
  assert.match(supply, /All other 16 required checks passed/);
  assert.match(supply, /At the 2026-12-18 checkpoint, OSPS-VM-05\.03 and Baseline 3 were not declared fulfilled/);
  assert.match(supply, /written confirmation remains pending/);
  assert.ok(supply.includes('openssf-compliance.html#recognition-status'));
  assert.ok(contributing.includes('openssf-supply-chain.html#required-sca-verification'));
});


test('OpenSSF recognition preserves current badge status and independent review limitations', async () => {
  const readme = await readFile(resolve(root, 'README.md'), 'utf8');
  const compliance = source.get('openssf-compliance.html');
  const contributing = source.get('contributing.html');
  const index = source.get('index.html');
  assert.ok(compliance.includes('id="recognition-status"'));
  for (const slug of ['baseline-3', 'passing', 'silver']) {
    const url = 'https://www.bestpractices.dev/en/projects/18199/' + slug;
    assert.ok(compliance.includes(url));
    assert.ok(readme.includes(url));
  }
  assert.match(compliance, /Baseline Level 3<\/a> \(100%/);
  assert.match(compliance, /Passing<\/a> \(100%\)/);
  assert.match(compliance, /Silver<\/a> is in progress, not awarded/);
  assert.match(compliance, /written confirmation is pending/);
  assert.match(compliance, /not independent certification/);
  assert.match(contributing, /formal written confirmation is pending/);
  assert.ok(index.includes('openssf-compliance.html#recognition-status'));
});

test('Toolkit 0.1.2 distribution candidate binds verified archives and the observed dependency graph', async () => {
  const base = resolve(root, 'reviews/community-readiness');
  const bytes = await readFile(resolve(base, 'toolkit-0.1.2.candidate.cdx.json'));
  const sbom = JSON.parse(bytes);
  const evidence = JSON.parse(await readFile(resolve(base, 'toolkit-0.1.2.distribution-evidence.json'), 'utf8'));
  const [toolkit, typescript, runtime] = evidence.archives;
  assert.equal(evidence.schemaValidation.sbomSha256, createHash('sha256').update(bytes).digest('hex'));
  assert.equal(sbom.specVersion, '1.6');
  assert.equal(sbom.compositions[0].aggregate, 'incomplete');
  assert.equal(toolkit.version, '0.1.2');
  assert.equal(runtime.version, '0.1.0');
  assert.equal(runtime.sha256, '7ac2740e7147ff411b0ec57b04e0d225ace2c8ce13cb6827a7842e08849db0ee');
  assert.deepEqual(toolkit.dependencies, { typescript: '5.8.3' });
  assert.deepEqual(typescript.dependencies, {});
  assert.deepEqual(runtime.dependencies, {});
  assert.equal(toolkit.files, 133);
  assert.equal(typescript.files, 130);
  assert.equal(toolkit.installedFilesVerified, true);
  assert.equal(typescript.installedFilesVerified, true);
  assert.equal(runtime.installedFilesVerified, false);
  for (const [component, archive] of [[sbom.metadata.component, toolkit], [sbom.components[0], typescript]]) {
    assert.equal(component.purl, 'pkg:npm/' + archive.name + '@' + archive.version);
    assert.deepEqual(component.hashes, [{ alg: 'SHA-256', content: archive.sha256 }, { alg: 'SHA-512', content: archive.sha512 }]);
    assert.equal('sha512-' + Buffer.from(archive.sha512, 'hex').toString('base64'), archive.integrity);
  }
  assert.equal(sbom.components.length, 1);
  assert.deepEqual(sbom.dependencies, [
    { ref: sbom.metadata.component.purl, dependsOn: [sbom.components[0].purl] },
    { ref: sbom.components[0].purl, dependsOn: [] }
  ]);
  assert.ok(sbom.metadata.properties.some(item => item.name === 'cryptobridge:status' && item.value === 'verified-candidate-not-adopted'));
});

test('Toolkit 0.1.6 distribution evidence and SBOMs match the portal release identity', async () => {
  const evidence = JSON.parse(await readFile(resolve(root, 'reviews/community-readiness/toolkit-0.1.6.distribution-evidence.json'), 'utf8'));
  const portal = await readFile(resolve(root, 'website/content/evidence.js'), 'utf8');
  const [toolkit, launcher] = evidence.archives;
  assert.deepEqual(evidence.archives.map(item => [item.name, item.version]), [['cryptobridge-research', '0.1.6'], ['cryptobridge', '0.1.6']]);
  assert.deepEqual(launcher.dependencies, { 'cryptobridge-research': toolkit.version });
  for (const value of [evidence.sourceRevision, evidence.sourceCI.split('/').at(-1), toolkit.sha256, toolkit.integrity]) assert.ok(portal.includes(value));
  const typescript = 'pkg:npm/typescript@' + toolkit.dependencies.typescript;
  const purl = item => 'pkg:npm/' + item.name + '@' + item.version;
  for (const [archive, record, libraries] of [[toolkit, evidence.sbom, [typescript]], [launcher, evidence.launcherSbom, [purl(toolkit), typescript]]]) {
    assert.equal('sha512-' + Buffer.from(archive.sha512, 'hex').toString('base64'), archive.integrity);
    const bytes = await readFile(resolve(root, record.file));
    const sbom = JSON.parse(bytes);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), record.sha256);
    assert.equal(sbom.metadata.component.purl, purl(archive));
    assert.deepEqual(sbom.metadata.component.hashes, [{ alg: 'SHA-256', content: archive.sha256 }, { alg: 'SHA-512', content: archive.sha512 }]);
    assert.equal(sbom.metadata.properties.find(item => item.name === 'cryptobridge:source-revision').value, evidence.sourceRevision);
    assert.equal(sbom.components.filter(item => item.type === 'file').length, archive.files);
    assert.deepEqual(sbom.components.filter(item => item.type === 'library').map(item => item.purl), libraries);
    assert.equal(sbom.compositions[0].aggregate, 'incomplete');
    assert.equal(record.adopted, false);
  }
  assert.match(evidence.limitations, /unadopted candidate/);
});
