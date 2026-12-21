import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const lockfiles = [
  'package-lock.json', 'website/package-lock.json',
  'reference/browser/package-lock.json', 'reference/browser-candidate/package-lock.json',
  'reference/website-webkit/package-lock.json',
  'reference/pq/package-lock.json', 'reference/schema/package-lock.json',
  'reference/agents/sdk-package-lock.json', 'reference/agents/modern-sdk-package-lock.json',
  'reference/fuzz/package-lock.json',
];
const severities = ['info', 'low', 'moderate', 'high', 'critical'];
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const count = value => Number.isSafeInteger(value) && value >= 0;

export function auditOutcome(result) {
  if (result.error || result.signal || ![0, 1].includes(result.status)) return 'unverified';
  try {
    const report = JSON.parse(result.stdout);
    const totals = report.metadata?.vulnerabilities;
    if (report.error || report.auditReportVersion !== 2 || !record(report.vulnerabilities) || !record(totals)) return 'unverified';
    if (![...severities, 'total'].every(key => count(totals[key]))) return 'unverified';
    const entries = Object.values(report.vulnerabilities);
    if (entries.some(entry => !record(entry) || !severities.includes(entry.severity))) return 'unverified';
    if (entries.length !== totals.total || severities.some(key => entries.filter(entry => entry.severity === key).length !== totals[key])) return 'unverified';
    if (totals.total > 0) return 'blocked';
    return result.status === 0 ? 'clear' : 'unverified';
  } catch { return 'unverified'; }
}

export function validateLockfile(lock) {
  if (lock.lockfileVersion !== 3 || !record(lock.packages) || !record(lock.packages[''])) throw new Error('Unsupported lockfile');
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (!path) continue;
    if (!record(entry) || entry.link || typeof entry.resolved !== 'string' || typeof entry.integrity !== 'string' || !entry.integrity.trim()) throw new Error('Unverified dependency source');
    const url = new URL(entry.resolved);
    if (url.origin !== 'https://registry.npmjs.org' || url.username || url.password || url.search || url.hash) throw new Error('Unapproved dependency source');
  }
}

export function checkLockfileCoverage(paths) {
  const actual = paths.filter(path => !path.startsWith('reviews/') && /(?:^|\/|-)package-lock\.json$/.test(path)).sort();
  if (JSON.stringify(actual) !== JSON.stringify([...lockfiles].sort())) throw new Error('Lockfile scope changed; review required');
}

export function isolatedNpmConfig(temp) {
  const user = join(temp, 'user.npmrc');
  const global = join(temp, 'global.npmrc');
  writeFileSync(user, '', { flag: 'wx', mode: 0o600 });
  writeFileSync(global, '', { flag: 'wx', mode: 0o600 });
  return ['--userconfig=' + user, '--globalconfig=' + global];
}

export function auditDiagnostic(result, outcome) {
  if (outcome !== 'unverified') return null;
  if (result.error?.code === 'ETIMEDOUT') return 'timeout';
  if (result.error) return 'process-error';
  if (result.signal) return 'interrupted';
  if (/double-loading config/i.test(result.stderr ?? '')) return 'configuration-conflict';
  try {
    const report = JSON.parse(result.stdout);
    if (report?.error) return 'npm-reported-error';
  } catch { return 'invalid-output'; }
  return 'invalid-or-inconsistent-report';
}

function audit(root, lockPath) {
  const temp = mkdtempSync(join(tmpdir(), 'cb-sca-'));
  try {
    const manifest = readFileSync(join(root, lockPath.replace(/-lock\.json$/, '.json')), 'utf8');
    const locked = readFileSync(join(root, lockPath), 'utf8');
    validateLockfile(JSON.parse(locked));
    writeFileSync(join(temp, 'package.json'), manifest);
    writeFileSync(join(temp, 'package-lock.json'), locked);
    const config = isolatedNpmConfig(temp);
    const result = spawnSync('npm', ['audit', '--package-lock-only', '--ignore-scripts', '--json', '--audit-level=low', '--include=dev', '--include=optional', '--include=peer', '--registry=https://registry.npmjs.org', ...config, '--fetch-retries=1', '--fetch-timeout=20000'], {
      cwd: temp, env: { PATH: process.env.PATH, HOME: temp, CI: 'true' }, encoding: 'utf8', timeout: 90000, maxBuffer: 8 * 1024 * 1024,
    });
    const outcome = auditOutcome(result);
    let report = null;
    try { report = JSON.parse(result.stdout); } catch {}
    return { lockfile: lockPath, outcome, diagnostic: auditDiagnostic(result, outcome), totals: report?.metadata?.vulnerabilities ?? null, findings: report?.vulnerabilities ?? null };
  } catch { return { lockfile: lockPath, outcome: 'unverified', diagnostic: 'input-or-configuration-error' }; }
  finally { rmSync(temp, { recursive: true, force: true }); }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const root = process.cwd();
    const listing = spawnSync('git', ['ls-files', '-z'], { cwd: root, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 15000 });
    if (listing.error || listing.status !== 0) throw new Error('Cannot establish lockfile scope');
    checkLockfileCoverage(listing.stdout.split('\0').filter(Boolean));
    const results = lockfiles.map(path => audit(root, path));
    console.log(JSON.stringify({ results }, null, 2));
    process.exitCode = results.some(item => item.outcome === 'unverified') ? 2 : results.some(item => item.outcome === 'blocked') ? 1 : 0;
  } catch (error) { console.error(error.message); process.exitCode = 2; }
}
