import { lstat, readdir } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { readSource } from '../core/read-source.js';
import { analyzeSource, createSourceResolver } from './semantic.js';
import { rules } from './rules.js';

const excluded = new Set(['node_modules', '.git', '.next', 'dist', 'coverage']);
const sourceExtension = /\.(?:js|jsx|mjs|cjs|ts|tsx)$/i;
const maxFileBytes = 1024 * 1024;
const maxEntries = 50000;
const maxDepth = 64;
const maxSourceBytes = 32 * 1024 * 1024;
const maxEvidencePerFile = 2000;
const maxEvidenceTotal = 10000;

export async function scan(root) {
  const entry = await lstat(root);
  if (!entry.isDirectory() || entry.isSymbolicLink()) throw new Error('Expected a directory');
  const findings = [];
  const skipped = [];
  const operations = [];
  const sources = new Map();
  let sourceBytes = 0;
  const semanticSkipped = [];
  const lexicalSkipped = [];
  const coverage = { filesRead: 0, filesParsed: 0, entriesVisited: 0, excludedDirectories: 0, symbolicLinks: 0, truncated: false };
  const display = path => relative(root, path).split('\\').join('/');
  let stopped = false;

  async function walk(dir, depth) {
    if (depth > maxDepth) {
      skipped.push(display(dir));
      coverage.truncated = true;
      return;
    }

    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      skipped.push(display(dir) || '.');
      return;
    }

    entries.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    for (const entry of entries) {
      if (stopped) break;
      if (++coverage.entriesVisited > maxEntries) {
        coverage.truncated = true;
        stopped = true;
        break;
      }
      const path = join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        coverage.symbolicLinks++;
      } else if (entry.isDirectory()) {
        if (excluded.has(entry.name)) coverage.excludedDirectories++;
        else await walk(path, depth + 1);
      } else if (entry.isFile() && sourceExtension.test(entry.name)) {
        try {
          const source = await readSource(path, maxFileBytes);
          const bytes = Buffer.byteLength(source, 'utf8');
          if (sourceBytes + bytes > maxSourceBytes) {
            coverage.truncated = true;
            skipped.push(display(path));
            stopped = true;
            break;
          }
          sourceBytes += bytes;
          sources.set(display(path), source);
          coverage.filesRead++;
          let fileFindings = 0;
          lexical: for (const [index, line] of source.split(/\r?\n/).entries()) {
            for (const rule of rules) {
              const match = rule.pattern.exec(line);
              if (!match) continue;
              if (fileFindings >= maxEvidencePerFile || findings.length >= maxEvidenceTotal) {
                coverage.truncated = true;
                lexicalSkipped.push({ file: display(path), reason: 'finding-limit' });
                break lexical;
              }
              fileFindings++;
              findings.push({
                file: display(path),
                line: index + 1,
                column: match.index + 1,
                algorithm: rule.algorithm,
                confidence: 'lexical'
              });
            }
          }
        } catch {
          skipped.push(display(path));
        }
      }
    }
  }

  await walk(root, 0);
  const lookup = createSourceResolver(sources);
  for (const [file, source] of sources) {
    try {
      if (operations.length >= maxEvidenceTotal) {
        coverage.truncated = true;
        semanticSkipped.push({ file, reason: 'operation-limit' });
        continue;
      }
      const semantic = analyzeSource(file, source, lookup, Math.min(maxEvidencePerFile, maxEvidenceTotal - operations.length));
      if (semantic.status === 'operation-limit') coverage.truncated = true;
      for (const operation of semantic.operations) operations.push(operation);
      if (semantic.status === 'parsed') coverage.filesParsed++;
      else semanticSkipped.push({ file, reason: semantic.status });
    } catch {
      semanticSkipped.push({ file, reason: 'analysis-error' });
    }
  }
  coverage.sourceBytes = sourceBytes;
  return { findings, operations, skipped, semanticSkipped, lexicalSkipped, coverage };
}
