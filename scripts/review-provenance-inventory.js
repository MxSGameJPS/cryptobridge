import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const oid = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

export function inventoryReviewTree(listing, revision) {
  if (!oid.test(revision) || typeof listing !== 'string' || !listing.endsWith('\0')) {
    throw new Error('Expected a complete NUL-delimited review tree and exact revision');
  }
  const groups = new Map();
  const paths = new Set();
  for (const row of listing.slice(0, -1).split('\0')) {
    const match = /^(100644|100755) blob ([0-9a-f]+)\t(reviews\/[^\0]+)$/.exec(row);
    if (!match || !oid.test(match[2]) || match[2].length !== revision.length ||
        /[\x00-\x1f\x7f]/.test(match[3]) || match[3].split('/').some(part => !part || part === '.' || part === '..') ||
        paths.has(match[3])) throw new Error('Unexpected review tree entry');
    const [, mode, blob, path] = match;
    paths.add(path);
    if (!groups.has(blob)) groups.set(blob, []);
    groups.get(blob).push({ path, mode, rights: 'unresolved' });
  }
  const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
  const records = [...groups].sort(([a], [b]) => compare(a, b)).map(([blob, entries]) => ({
    blob, entries: entries.sort((a, b) => compare(a.path, b.path))
  }));
  return {
    schemaVersion: '1.0', revision, scope: 'reviews/', files: paths.size,
    uniqueBlobs: groups.size, repeatedGroups: records.filter(group => group.entries.length > 1).length,
    repeatedOccurrences: paths.size - groups.size, rightsEstablished: false, groups: records
  };
}

export function reviewProvenanceInventory(revision = 'HEAD', cwd = process.cwd()) {
  if (revision !== 'HEAD' && !oid.test(revision)) throw new Error('Expected HEAD or an exact commit ID');
  const git = args => execFileSync('git', args, { cwd, encoding: 'utf8', timeout: 15000, maxBuffer: 4 * 1024 * 1024 });
  const commit = git(['rev-parse', '--verify', revision + '^{commit}']).trim();
  if (!oid.test(commit) || (revision !== 'HEAD' && revision !== commit)) throw new Error('Invalid commit identity');
  return inventoryReviewTree(git(['ls-tree', '-r', '-z', '--full-tree', commit, '--', 'reviews/']), commit);
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  if (process.argv.length > 3) throw new Error('Usage: node scripts/review-provenance-inventory.js [HEAD|commit]');
  console.log(JSON.stringify(reviewProvenanceInventory(process.argv[2]), null, 2));
}
