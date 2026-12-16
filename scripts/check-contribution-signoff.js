import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const oid = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
function git(root, args, input) {
  const result = spawnSync('git', ['--no-replace-objects', ...args], { cwd: root, input, env: { ...process.env, GIT_NO_LAZY_FETCH: '1' }, encoding: 'utf8', timeout: 15000, maxBuffer: 4 * 1024 * 1024, windowsHide: true });
  if (result.error || result.status !== 0) throw new Error('Unable to verify contribution history');
  return result.stdout;
}

export function hasAuthorSignoff(author, trailers) {
  if (!/^[^<>\r\n]+ <[^<>\s]+>$/.test(author)) return false;
  return trailers.split(/\r?\n/).some(line => /^Signed-off-by:[ \t]+/i.test(line) && line.replace(/^Signed-off-by:[ \t]+/i, '').trim() === author);
}

export function hasContributionSignoffs(author, trailers) {
  const coauthors = trailers.split(/\r?\n/).filter(line => /^Co-authored-by:/i.test(line)).map(line => line.replace(/^Co-authored-by:[ \t]*/i, '').trim());
  return [author, ...coauthors].every(identity => hasAuthorSignoff(identity, trailers));
}

export function inspectContributions(root, base, head) {
  if (!oid.test(base) || !oid.test(head)) throw new Error('Expected full commit object IDs');
  if (git(root, ['rev-parse', '--is-shallow-repository']).trim() !== 'false') throw new Error('Complete Git history required');
  for (const revision of [base, head]) {
    if (git(root, ['cat-file', '-t', revision]).trim() !== 'commit') throw new Error('Expected commit objects');
  }
  git(root, ['merge-base', base, head]);
  const commits = git(root, ['rev-list', '--max-count=2049', base + '..' + head]).split('\n').filter(Boolean);
  if (commits.length === 0) throw new Error('No new contribution commits');
  if (commits.length > 2048) throw new Error('Contribution history limit exceeded');
  const findings = [];
  for (const commit of commits) {
    if (!oid.test(commit)) throw new Error('Invalid commit identity');
    const author = git(root, ['show', '-s', '--no-show-signature', '--format=%an <%ae>', commit]).trimEnd();
    const message = git(root, ['show', '-s', '--no-show-signature', '--format=%B', commit]);
    const trailers = git(root, ['-c', 'trailer.separators=:', 'interpret-trailers', '--parse'], message);
    if (!hasContributionSignoffs(author, trailers)) findings.push(commit);
  }
  return { base, head, commits: commits.length, missingSignoff: findings };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const result = inspectContributions(process.cwd(), process.argv[2], process.argv[3]);
    console.log(JSON.stringify(result, null, 2));
    process.exitCode = result.missingSignoff.length ? 1 : 0;
  } catch (error) { console.error(error.message); process.exitCode = 2; }
}
