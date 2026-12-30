import { opendir } from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
import { join, relative } from 'node:path';
import { readSource, openScope, verifyDirectory } from '../core/read-source.js';
import { analyzeSource, createSourceResolver } from './semantic.js';
import { lexicalFindings, classifyFindings, escapedLiteralFindings, fileRole } from './lexical.js';
import { standaloneScript } from './markup.js';
import { sourceDigest, directoryStamp, revalidateSources } from './source-integrity.js';
import { verifyAdapterVersions } from './adapter-versions.js';

const infrastructure = new Set(['node_modules', '.git']);
const generated = new Set(['.next', 'dist', 'coverage']);
const sourceExtension = /\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts)$/i;
const markupExtension = /\.(?:vue|svelte|astro|html|htm)$/i;
const configurationExtension = /\.(?:json|yaml|yml)$/i;
const maxFileBytes = 1024 * 1024;
const defaultMaxEntries = 50000;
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
  return scanInternal(root, options);
}

export async function scanRestricted(scope) {
  await verifyDirectory(scope, scope.path);
  const result = await scanInternal(scope.path, {
    maxEntries: 2048, maxEnumeratedEntries: 2048, maxDurationMs: 10000, includeTests: false
  }, scope);
  await verifyDirectory(scope, scope.path);
  return result;
}

async function scanInternal(root, options, authorizedScope) {
  const restricted = authorizedScope !== undefined;
  const fileLimit = restricted ? 256 * 1024 : maxFileBytes;
  const sourceLimit = restricted ? 2 * 1024 * 1024 : maxSourceBytes;
  const evidencePerFile = restricted ? 512 : maxEvidencePerFile;
  const evidenceTotal = restricted ? 2048 : maxEvidenceTotal;
  const operationLimit = restricted ? evidenceTotal : options.maxOperations ?? evidenceTotal;
  if (!Number.isSafeInteger(operationLimit) || operationLimit < 1 || operationLimit > 50000) {
    throw new Error('Expected maxOperations between 1 and 50000');
  }
  const explicit = exclusions(options);
  const maxEntries = options.maxEntries ?? defaultMaxEntries;
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > defaultMaxEntries) {
    throw new Error('Expected maxEntries between 1 and 50000');
  }
  const maxEnumeratedEntries = options.maxEnumeratedEntries ?? defaultMaxEntries;
  if (!Number.isSafeInteger(maxEnumeratedEntries) || maxEnumeratedEntries < 1 || maxEnumeratedEntries > defaultMaxEntries) {
    throw new Error('Expected maxEnumeratedEntries between 1 and 50000');
  }
  const duration = options.maxDurationMs ?? 30000;
  if (!Number.isSafeInteger(duration) || duration < 1 || duration > 120000) {
    throw new Error('Expected maxDurationMs between 1 and 120000');
  }
  const deadline = performance.now() + duration;
  const expired = () => performance.now() >= deadline;
  if (options.includeTests !== undefined && typeof options.includeTests !== 'boolean') {
    throw new Error('Expected includeTests to be boolean');
  }
  const { onProgress } = options;
  if (onProgress !== undefined && typeof onProgress !== 'function') throw new Error('Expected onProgress to be a function');
  // Progress is only an observation: a failing callback, sync or async, never changes the analysis.
  const progress = (phase, done, total) => {
    try { onProgress({ phase, done, total })?.catch?.(() => {}); } catch {}
  };
  const scope = authorizedScope ?? await openScope(root);
  root = scope.path;
  const findings = [];
  const skipped = [];
  const operations = [];
  const auxiliaryOperations = [];
  let auxiliaryOperationsTruncated = false;
  const sources = new Map();
  const sourceEvidence = new Map();
  const directoryEvidence = new Map();
  const enumeratedDirectories = new Map();
  const lexicalByFile = new Map();
  const scopeExclusions = [];
  const unsupportedFiles = [];
  let sourceBytes = 0;
  const semanticSkipped = [];
  const lexicalSkipped = [];
  const coverage = {
    filesRead: 0, filesParsed: 0, entriesVisited: 0, excludedDirectories: 0,
    symbolicLinks: 0, truncated: false, unsupportedSources: 0,
    configurationFiles: 0, otherFiles: 0, timeLimitReached: false, entryLimitReached: false,
    entriesEnumerated: 0, enumerationLimitReached: false
  };
  const display = path => relative(root, path).split('\\').join('/');
  let stopped = false;
  function timeLimit() {
    if (!expired()) return false;
    coverage.timeLimitReached = true;
    coverage.truncated = true;
    stopped = true;
    return true;
  }

  async function walk(dir, depth) {
    if (timeLimit()) { skipped.push(display(dir) || '.'); return; }
    if (depth > maxDepth) {
      skipped.push(display(dir));
      coverage.truncated = true;
      return;
    }
    const entries = [];
    try {
      const initialStamp = await directoryStamp(scope, dir);
      const handle = await opendir(dir, { bufferSize: 64 });
      for await (const entry of handle) {
        if (timeLimit()) { skipped.push(display(dir) || '.'); return; }
        if (coverage.entriesEnumerated >= maxEnumeratedEntries) {
          coverage.truncated = true;
          coverage.enumerationLimitReached = true;
          skipped.push(display(dir) || '.');
          stopped = true;
          return;
        }
        coverage.entriesEnumerated++;
        entries.push(entry);
      }
      if (await directoryStamp(scope, dir) !== initialStamp) {
        coverage.truncated = true;
        skipped.push(display(dir) || '.');
        return;
      }
      directoryEvidence.set(dir, initialStamp);
    } catch {
      skipped.push(display(dir) || '.');
      return;
    }
    enumeratedDirectories.set(display(dir) || '.', new Set(entries.map(entry => entry.name.toLowerCase().replace(/(?<![. ])[. ]+$/, ''))));
    entries.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    for (const entry of entries) {
      if (stopped) break;
      if (timeLimit()) { skipped.push(display(dir) || '.'); break; }
      if (coverage.entriesVisited >= maxEntries) {
        coverage.truncated = true;
        coverage.entryLimitReached = true;
        skipped.push(display(dir) || '.');
        stopped = true;
        break;
      }
      coverage.entriesVisited++;
      const path = join(dir, entry.name);
      const file = display(path);
      if (entry.isSymbolicLink()) {
        coverage.symbolicLinks++;
        scopeExclusions.push({ path: file, reason: 'symbolic-link' });
      } else if (restricted && (entry.name.startsWith('.') ||
          /^(?:secrets?|credentials?|private|keys?)$/i.test(entry.name)) && !infrastructure.has(entry.name)) {
        if (entry.isDirectory()) coverage.excludedDirectories++;
        scopeExclusions.push({ path: file, reason: 'restricted-profile' });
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
        if (restricted && !supported) {
          scopeExclusions.push({ path: file, reason: 'restricted-profile' });
          continue;
        }
        if (restricted && sourceBytes >= sourceLimit) {
          coverage.truncated = true;
          skipped.push(file);
          stopped = true;
          break;
        }
        try {
          const limit = restricted ? Math.min(fileLimit, sourceLimit - sourceBytes) : fileLimit;
          const source = await readSource(path, limit, scope, { rejectHardLinks: restricted });
          if (timeLimit()) { skipped.push(file); break; }
          const bytes = Buffer.byteLength(source, 'utf8');
          if (sourceBytes + bytes > sourceLimit) {
            coverage.truncated = true;
            skipped.push(file);
            stopped = true;
            break;
          }
          sourceBytes += bytes;
          coverage.filesRead++;
          if (onProgress) progress('read', coverage.filesRead);
          sourceEvidence.set(path, { digest: sourceDigest(source), limit });
          const lexical = lexicalFindings(file, source, Math.min(evidencePerFile, evidenceTotal - findings.length), role, expired);
          if (lexical.truncated) {
            coverage.truncated = true;
            lexicalSkipped.push({ file, reason: lexical.reason ?? 'finding-limit' });
            if (lexical.reason === 'time-limit') timeLimit();
          }
          for (const finding of lexical.findings) findings.push(finding);
          if (supported) {
            sources.set(file, source);
            lexicalByFile.set(file, lexical.findings);
          } else if (kind === 'source-format') {
            const embedded = standaloneScript(file, source);
            if (embedded !== undefined) sources.set(file, embedded);
          }
        } catch {
          skipped.push(file);
        }
      }
    }
  }

  await walk(root, 0);
  const lookup = createSourceResolver(sources, expired, enumeratedDirectories);
  const adapterReads = [];
  let analyzed = 0;
  let nativeWarnings = 0;
  for (const [file, source] of sources) {
    try {
      if (timeLimit()) {
        semanticSkipped.push({ file, reason: 'time-limit' });
        continue;
      }
      const context = lookup(file);
      if (lexicalByFile.has(file)) {
        const raw = lexicalByFile.get(file);
        classifyFindings(source, context?.parsed, raw, expired);
        if (source.includes('\\u') || source.includes('\\x')) {
          const escaped = escapedLiteralFindings(file, source, context?.parsed,
            Math.min(evidencePerFile - raw.length, evidenceTotal - findings.length), fileRole(file), expired);
          findings.push(...escaped.findings);
          if (escaped.truncated) {
            coverage.truncated = true;
            if (!lexicalSkipped.some(item => item.file === file)) lexicalSkipped.push({ file, reason: escaped.reason });
            if (escaped.reason === 'time-limit') timeLimit();
          }
        }
      }
      if (operations.length >= operationLimit) {
        coverage.truncated = true;
        semanticSkipped.push({ file, reason: 'operation-limit' });
        continue;
      }
      const semantic = analyzeSource(file, source, lookup, Math.min(evidencePerFile, operationLimit - operations.length),
        Math.min(32, evidenceTotal - nativeWarnings), Math.min(evidencePerFile, evidenceTotal - auxiliaryOperations.length));
      if (semantic.status === 'operation-limit') coverage.truncated = true;
      if (semantic.status === 'time-limit') timeLimit();
      for (const operation of semantic.operations) operations.push(operation);
      for (const item of semantic.auxiliaryOperations ?? []) auxiliaryOperations.push(item);
      if (semantic.auxiliaryOperationsTruncated) auxiliaryOperationsTruncated = true;
      if (semantic.adapterLibraries || semantic.adapterDefaultNamespaces) adapterReads.push({
        file, libraries: semantic.adapterLibraries ?? [], defaultNamespaces: semantic.adapterDefaultNamespaces ?? []
      });
      if (semantic.status === 'parsed') {
        coverage.filesParsed++;
        const libraries = semantic.unsupportedLibraries;
        const { nativeCalls, nativeCallLimitReached, suspectedTerms } = semantic;
        nativeWarnings += nativeCalls?.length ?? 0;
        if (nativeCallLimitReached) coverage.truncated = true;
        const reason = semantic.unresolvedCryptoAcquisition ? 'crypto-acquisition-unresolved'
          : semantic.escapedCryptoBinding ? 'crypto-binding-escape'
          : libraries ? 'crypto-library-unsupported'
          : nativeCalls || nativeCallLimitReached ? 'crypto-native-unsupported'
          : suspectedTerms ? 'crypto-library-suspected' : undefined;
        if (reason) semanticSkipped.push({ file, reason, ...(libraries ? { libraries } : {}),
          ...(nativeCalls ? { nativeCalls } : {}), ...(nativeCallLimitReached ? { nativeCallLimitReached } : {}),
          ...(suspectedTerms ? { suspectedTerms } : {}) });
      } else semanticSkipped.push({ file, reason: semantic.status });
    } catch {
      semanticSkipped.push({ file, reason: 'analysis-error' });
    } finally {
      if (onProgress) progress('analyze', ++analyzed, sources.size);
    }
  }
  await verifyAdapterVersions({ scope, operations, auxiliaryOperations, reads: adapterReads, semanticSkipped, sources: sourceEvidence, restricted, expired, deadline });
  const unstable = await revalidateSources(scope, sourceEvidence, directoryEvidence, expired, restricted);
  if (unstable.length) {
    coverage.truncated = true;
    const alreadySkipped = new Set(skipped);
    for (const path of unstable) {
      const file = display(path) || '.';
      if (!alreadySkipped.has(file)) {
        alreadySkipped.add(file);
        skipped.push(file);
      }
    }
  }
  for (const finding of findings) delete finding.offset;
  timeLimit();
  coverage.sourceBytes = sourceBytes;
  coverage.resolver = lookup.statistics();
  return { findings, operations, auxiliaryOperations, auxiliaryOperationsTruncated, skipped, semanticSkipped, lexicalSkipped, coverage, scopeExclusions, unsupportedFiles };
}
