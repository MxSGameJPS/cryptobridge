import { unavailable } from './workspace.js';
import { apiClassification } from '../scanner/crypto-api-catalog.js';
import { countCallSites } from '../core/call-sites.js';
import { auxiliaryCategory } from '../scanner/libraries/index.js';

const maxEntries = 2048;
const maxEvidence = 2048;
const maxBytes = 2 * 1024 * 1024;
const count = (value, limit = maxEntries) => Number.isSafeInteger(value) && value >= 0 && value <= limit;
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const boundedArray = (value, limit) => Array.isArray(value) && count(value.length, limit);
const boolean = value => typeof value === 'boolean';

export function summarizeRestrictedScan(scan) {
  try {
    if (!record(scan) || !record(scan.coverage)) return unavailable();
    const { findings, operations, auxiliaryOperations, auxiliaryOperationsTruncated, skipped, semanticSkipped, lexicalSkipped, scopeExclusions,
      unsupportedFiles, coverage } = scan;
    if (!boundedArray(findings, maxEvidence) || !boundedArray(operations, maxEvidence) ||
        !boundedArray(auxiliaryOperations, maxEvidence) || !boolean(auxiliaryOperationsTruncated) ||
        ![skipped, semanticSkipped, lexicalSkipped, scopeExclusions, unsupportedFiles]
          .every(items => boundedArray(items, maxEntries + 1))) return unavailable();
    const { filesRead, filesParsed, entriesVisited, entriesEnumerated, sourceBytes, truncated,
      timeLimitReached, entryLimitReached, enumerationLimitReached, resolver } = coverage;
    if (![filesRead, filesParsed, entriesVisited, entriesEnumerated, coverage.excludedDirectories,
      coverage.symbolicLinks, coverage.unsupportedSources, coverage.configurationFiles,
      coverage.otherFiles].every(value => count(value)) || !count(sourceBytes, maxBytes) ||
        filesParsed > filesRead || filesRead > entriesVisited || entriesVisited > entriesEnumerated ||
        ![truncated, timeLimitReached, entryLimitReached, enumerationLimitReached].every(boolean) ||
        !record(resolver) || !count(resolver.publicSpkiContextLimitHits, Number.MAX_SAFE_INTEGER) ||
        !count(resolver.publicSpkiScanLimitHits, Number.MAX_SAFE_INTEGER)) return unavailable();

    let unresolved = 0;
    let alternativeOperations = 0;
    let incompleteAlternatives = 0;
    for (const item of operations) {
      if (!record(item) || item.confidence !== 'static-call' ||
          !(item.algorithm === null || typeof item.algorithm === 'string' && item.algorithm.length > 0) ||
          (item.possibleAlgorithms !== undefined && !boundedArray(item.possibleAlgorithms, 64)) ||
          (item.possibleAlgorithmsIncomplete !== undefined && !boolean(item.possibleAlgorithmsIncomplete))) {
        return unavailable();
      }
      if (item.algorithm === null) unresolved++;
      if (item.possibleAlgorithms?.length) alternativeOperations++;
      if (item.possibleAlgorithmsIncomplete === true) incompleteAlternatives++;
    }
    for (const item of auxiliaryOperations) {
      if (!record(item) || typeof item.file !== 'string' || !Number.isSafeInteger(item.line) || item.line < 1 ||
          !Number.isSafeInteger(item.column) || item.column < 1 || typeof item.library !== 'string' ||
          typeof item.method !== 'string' || typeof item.category !== 'string' ||
          (apiClassification(item.library, item.method)?.category ??
            auxiliaryCategory(item.library, item.method)) !== item.category) return unavailable();
    }
    for (const item of findings) {
      if (!record(item) || item.confidence !== 'lexical') return unavailable();
    }
    const publicSpkiLimited = resolver.publicSpkiContextLimitHits > 0 || resolver.publicSpkiScanLimitHits > 0;
    const analysisIncomplete = truncated || timeLimitReached || entryLimitReached || enumerationLimitReached ||
      publicSpkiLimited || filesParsed !== filesRead || skipped.length > 0 ||
      semanticSkipped.length > 0 || lexicalSkipped.length > 0;
    const result = {
      schemaVersion: '1.0', status: 'available', outcome: 'inconclusive',
      counts: { lexicalIndicators: findings.length, staticOperations: operations.length,
        auxiliaryOperations: auxiliaryOperations.length,
        unresolvedOperations: unresolved, operationsWithAlternatives: alternativeOperations,
        operationsWithIncompleteAlternatives: incompleteAlternatives, callSites: countCallSites(operations) },
      coverage: { filesRead, filesParsed, entriesVisited, entriesEnumerated,
        skippedEntries: skipped.length, semanticSkips: semanticSkipped.length, lexicalSkips: lexicalSkipped.length,
        excludedEntries: scopeExclusions.length, unsupportedFiles: unsupportedFiles.length,
        truncated, timeLimitReached, entryLimitReached, enumerationLimitReached, publicSpkiLimited,
        analysisIncomplete, scopeLimited: true },
      auxiliaryOperationsTruncated,
      policyEvaluated: false, sourceSnapshotAuthenticated: false,
      approvalRequired: true, executionAuthorized: false
    };
    return Buffer.byteLength(JSON.stringify(result), 'utf8') <= 4096 ? result : unavailable();
  } catch {
    return unavailable();
  }
}

const countKeys = ['lexicalIndicators', 'staticOperations', 'unresolvedOperations',
  'operationsWithAlternatives', 'operationsWithIncompleteAlternatives', 'callSites', 'auxiliaryOperations'];
const coverageCounts = ['filesRead', 'filesParsed', 'entriesVisited', 'entriesEnumerated'];
const coverageLists = ['skippedEntries', 'semanticSkips', 'lexicalSkips', 'excludedEntries', 'unsupportedFiles'];
const coverageFlags = ['truncated', 'timeLimitReached', 'entryLimitReached', 'enumerationLimitReached',
  'publicSpkiLimited', 'analysisIncomplete', 'scopeLimited'];
const exactKeys = (value, keys) => record(value) && Object.keys(value).length === keys.length &&
  keys.every(key => Object.hasOwn(value, key));

export function validateScanSummary(value) {
  if (!exactKeys(value, ['schemaVersion', 'status', 'outcome', 'counts', 'coverage',
    'policyEvaluated', 'sourceSnapshotAuthenticated', 'approvalRequired', 'executionAuthorized', 'auxiliaryOperationsTruncated']) ||
    value.schemaVersion !== '1.0' || value.status !== 'available' || value.outcome !== 'inconclusive' ||
    !boolean(value.auxiliaryOperationsTruncated) || value.policyEvaluated !== false || value.sourceSnapshotAuthenticated !== false ||
    value.approvalRequired !== true || value.executionAuthorized !== false) return unavailable();
  const { counts, coverage } = value;
  if (!exactKeys(counts, countKeys) || !countKeys.every(key => count(counts[key], maxEvidence)) ||
    counts.unresolvedOperations > counts.staticOperations ||
    counts.operationsWithAlternatives > counts.staticOperations ||
    counts.operationsWithIncompleteAlternatives > counts.staticOperations ||
    counts.callSites > counts.staticOperations || counts.staticOperations > 0 && counts.callSites === 0 ||
    !exactKeys(coverage, [...coverageCounts, ...coverageLists, ...coverageFlags]) ||
    !coverageCounts.every(key => count(coverage[key])) ||
    !coverageLists.every(key => count(coverage[key], maxEntries + 1)) ||
    !coverageFlags.every(key => boolean(coverage[key])) || coverage.scopeLimited !== true ||
    coverage.filesParsed > coverage.filesRead || coverage.filesRead > coverage.entriesVisited ||
    coverage.entriesVisited > coverage.entriesEnumerated) return unavailable();
  const incomplete = coverage.truncated || coverage.timeLimitReached || coverage.entryLimitReached ||
    coverage.enumerationLimitReached || coverage.publicSpkiLimited ||
    coverage.filesParsed !== coverage.filesRead || coverage.skippedEntries > 0 ||
    coverage.semanticSkips > 0 || coverage.lexicalSkips > 0;
  if (coverage.analysisIncomplete !== incomplete) return unavailable();
  return value;
}
