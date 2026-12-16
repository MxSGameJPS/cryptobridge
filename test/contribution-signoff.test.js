import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';
import { hasAuthorSignoff, hasContributionSignoffs, inspectContributions } from '../scripts/check-contribution-signoff.js';

const author = 'Fixture Author <fixture@example.invalid>';
test('accepts a matching author trailer', () => {
  assert.equal(hasAuthorSignoff(author, 'Signed-off-by: ' + author + '\n'), true);
});
test('rejects missing or mismatched signoffs', () => {
  for (const trailers of ['', 'Signed-off-by: Other <fixture@example.invalid>', 'Signed-off-by: Fixture Author <other@example.invalid>', 'Co-authored-by: ' + author]) assert.equal(hasAuthorSignoff(author, trailers), false);
});
test('rejects revision expressions and missing commit identities', () => {
  assert.throws(() => inspectContributions('.', 'HEAD', 'main'), /full commit/);
});
test('inspects each new commit, not merely the final commit', () => {
  const root = mkdtempSync(join(tmpdir(), 'cb-dco-'));
  const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  try {
    git('init', '-q');
    git('config', 'user.name', 'Fixture Author');
    git('config', 'user.email', 'fixture@example.invalid');
    git('config', 'commit.gpgsign', 'false');
    git('commit', '--allow-empty', '-qm', 'historical baseline');
    const base = git('rev-parse', 'HEAD');
    git('commit', '--allow-empty', '-qsm', 'valid contribution');
    const signed = git('rev-parse', 'HEAD');
    assert.deepEqual(inspectContributions(root, base, signed).missingSignoff, []);
    git('commit', '--allow-empty', '-qm', 'unsigned contribution');
    const unsigned = git('rev-parse', 'HEAD');
    git('commit', '--allow-empty', '-qsm', 'another valid contribution');
    const head = git('rev-parse', 'HEAD');
    assert.deepEqual(inspectContributions(root, base, head).missingSignoff, [unsigned]);
    assert.equal(inspectContributions(root, base, head).commits, 3);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
test('rejects signoff text outside the Git trailer block', () => {
  const root = mkdtempSync(join(tmpdir(), 'cb-dco-'));
  const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  try {
    git('init', '-q');
    git('config', 'user.name', 'Fixture Author');
    git('config', 'user.email', 'fixture@example.invalid');
    git('config', 'commit.gpgsign', 'false');
    git('commit', '--allow-empty', '-qm', 'base');
    const base = git('rev-parse', 'HEAD');
    git('commit', '--allow-empty', '-qm', 'body example\n\nSigned-off-by: ' + author + '\n\nNot a trailer.');
    const head = git('rev-parse', 'HEAD');
    assert.deepEqual(inspectContributions(root, base, head).missingSignoff, [head]);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('requires personal signoff from each declared coauthor', () => {
  const other = 'Other Author <other@example.invalid>';
  const first = 'Signed-off-by: ' + author + '\nCo-authored-by: ' + other + '\n';
  assert.equal(hasContributionSignoffs(author, first), false);
  assert.equal(hasContributionSignoffs(author, first + 'Signed-off-by: ' + other + '\n'), true);
  assert.equal(hasContributionSignoffs(author, 'Signed-off-by: ' + author + '\nCo-authored-by: invalid'), false);
});
test('fails closed on shallow history and empty contribution range', () => {
  const root = mkdtempSync(join(tmpdir(), 'cb-dco-depth-'));
  const origin = join(root, 'origin');
  const shallow = join(root, 'shallow');
  const git = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  try {
    git(root, 'init', '-q', origin);
    git(origin, 'config', 'user.name', 'Fixture Author');
    git(origin, 'config', 'user.email', 'fixture@example.invalid');
    git(origin, 'config', 'commit.gpgsign', 'false');
    git(origin, 'commit', '--allow-empty', '-qsm', 'base');
    const base = git(origin, 'rev-parse', 'HEAD');
    assert.throws(() => inspectContributions(origin, base, base), /No new contribution/);
    git(origin, 'commit', '--allow-empty', '-qsm', 'new');
    const head = git(origin, 'rev-parse', 'HEAD');
    git(root, 'clone', '-q', '--depth=1', pathToFileURL(origin).href, shallow);
    assert.throws(() => inspectContributions(shallow, base, head), /Complete Git history/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
