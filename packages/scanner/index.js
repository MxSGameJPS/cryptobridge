import { lstat, readdir } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { readSource } from '../core/read-source.js';
import { analyzeSource, createSourceResolver } from './semantic.js';
import { lexicalFindings, classifyFindings, fileRole } from './lexical.js';

const infrastructure = new Set(['node_modules', '.git']);
const generated = new Set(['.next', 'dist', 'coverage']);
const sourceExtension = /\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)$/i;
const markupExtension = /\.(?:vue|svelte|astro|html|htm)$/i;
const configurationExtension = /\.(?:json|yaml|yml)$/i;
const maxFileBytes = 1024 * 1024;
const maxEntries = 50000;
const maxDepth = 64;
const maxSourceBytes = 32 * 1024 * 1024;
const maxEvidencePerFile = 2000;
const maxEvidenceTotal = 10000;

function exclusions(options) {
  const values = options.exclude ?? [];
  if (!Array.isArray(values) || values.length > 128 || values.some(value =>
    typeof value !== 'string' || !value.length || value.length > 1024 ||
    /[\\:*?\[\]\x00-\x1f]/.test(value) ||
    value.split('/').some(part => !part || part === '.' || part === '..'))) {
    throw new Error('Expected root-relative literal exclusion paths');
  }
  return new Set(values);
}

export async function scan(root, options = {}) {
  const explicit = exclusions(options);
  if (options.includeTests !== undefined && typeof options.includeTests !== 'boolean') {
    throw new Error('Expected includeTests to be boolean');
  }
  const entry = await lstat(root);
  if (!entry.isDirectory() || entry.isSymbolicLink()) throw new Error('Expected a directory');
  const findings = [];
  const skipped = [];
  const operations = [];
  const sources = new Map();
  const lexicalByFile = new Map();
  const scopeExclusions = [];
  const unsupportedFiles = [];
  let sourceBytes = 0;
  const semanticSkipped = [];
  const lexicalSkipped = [];
  const coverage = {
    filesRead: 0, filesParsed: 0, entriesVisited: 0, excludedDirectories: 0,
    symbolicLinks: 0, truncated: false, unsupportedSources: 0,
    configurationFiles: 0, otherFiles: 0
  };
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
      if (coverage.entriesVisited >= maxEntries) {
        coverage.truncated = true;
        stopped = true;
        break;
      }
      coverage.entriesVisited++;
      const path = join(dir, entry.name);
      const file = display(path);
      if (entry.isSymbolicLink()) {
        coverage.symbolicLinks++;
        scopeExclusions.push({ path: file, reason: 'symbolic-link' });
      } else if (explicit.has(file)) {
        if (entry.isDirectory()) coverage.excludedDirectories++;
        scopeExclusions.push({ path: file, reason: 'explicit' });
      } else if (entry.isDirectory()) {
        const reason = infrastructure.has(entry.name) ? 'infrastructure'
          : depth === 0 && generated.has(entry.name) ? 'generated-directory' : null;
        if (reason) {
          coverage.excludedDirectories++;
          scopeExclusions.push({ path: file, reason });
        } else await walk(path, depth + 1);
      } else if (entry.isFile()) {
        const supported = sourceExtension.test(entry.name);
        const kind = markupExtension.test(entry.name) ? 'source-format'
          : configurationExtension.test(entry.name) ? 'configuration' : null;
        if (!supported && !kind) {
          coverage.otherFiles++;
          continue;
        }
        const role = fileRole(file, kind);
        if (options.includeTests === false && role === 'test') {
          scopeExclusions.push({ path: file, reason: 'test-source' });
          continue;
        }
        if (kind) {
          unsupportedFiles.push({ file, extension: entry.name.slice(entry.name.lastIndexOf('.')).toLowerCase(), kind });
          if (kind === 'source-format') coverage.unsupportedSources++;
          else coverage.configurationFiles++;
        }
        try {
          const source = await readSource(path, maxFileBytes);
          const bytes = Buffer.byteLength(source, 'utf8');
          if (sourceBytes + bytes > maxSourceBytes) {
            coverage.truncated = true;
            skipped.push(file);
            stopped = true;
            break;
          }
          sourceBytes += bytes;
          coverage.filesRead++;
          const lexical = lexicalFindings(file, source, Math.min(maxEvidencePerFile, maxEvidenceTotal - findings.length), role);
          if (lexical.truncated) {
            coverage.truncated = true;
            lexicalSkipped.push({ file, reason: 'finding-limit' });
          }
          for (const finding of lexical.findings) findings.push(finding);
          if (supported) {
            sources.set(file, source);
            lexicalByFile.set(file, lexical.findings);
          }
        } catch {
          skipped.push(file);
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
      const context = lookup(file);
      classifyFindings(source, context?.parsed, lexicalByFile.get(file));
      const semantic = analyzeSource(file, source, lookup, Math.min(maxEvidencePerFile, maxEvidenceTotal - operations.length));
      if (semantic.status === 'operation-limit') coverage.truncated = true;
      for (const operation of semantic.operations) operations.push(operation);
      if (semantic.status === 'parsed') coverage.filesParsed++;
      else semanticSkipped.push({ file, reason: semantic.status });
    } catch {
      semanticSkipped.push({ file, reason: 'analysis-error' });
    }
  }
  for (const finding of findings) delete finding.offset;
  coverage.sourceBytes = sourceBytes;
  return { findings, operations, skipped, semanticSkipped, lexicalSkipped, coverage, scopeExclusions, unsupportedFiles };
}
