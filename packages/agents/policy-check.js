import { staticParameterEvidence } from '../core/parameter-evidence.js';
import { evaluate, policy } from '../policy/index.js';
import { blockedOperations } from '../policy/custom.js';
import { unmatchedLexicalFindings } from '../scanner/evidence.js';
import { coverageEvidence } from '../core/coverage-evidence.js';
import { unavailable } from './workspace.js';

const maxEvidence = 4096;
const label = value => typeof value === 'string' && value.length > 0 && value.length <= 128;
const location = item => item && typeof item.file === 'string' && item.file.length > 0 &&
  item.file.length <= 1024 && Number.isSafeInteger(item.line) && item.line > 0 &&
  Number.isSafeInteger(item.column) && item.column > 0;

function validReport(report) {
  return report?.schemaVersion === '1.1' &&
    Array.isArray(report.findings) && Array.isArray(report.operations) &&
    report.findings.length + report.operations.length <= maxEvidence &&
    report.findings.every(item => location(item) && item.confidence === 'lexical' && label(item.algorithm)) &&
    report.operations.every(item => location(item) && item.confidence === 'static-call' &&
      (item.algorithm === null || label(item.algorithm)) &&
      label(item.library) && label(item.method) && label(item.purpose) &&
      (item.possibleAlgorithms === undefined || Array.isArray(item.possibleAlgorithms) &&
        item.possibleAlgorithms.length <= 64 && item.possibleAlgorithms.every(label)));
}

function evidence(item, parameterPolicy = false) {
  const parameters = staticParameterEvidence(item);
  const configuredHash = parameters?.configuredHash;
  return { file: item.file, line: item.line, column: item.column, algorithm: item.algorithm,
    confidence: item.confidence, purpose: item.purpose, context: item.context, fileRole: item.fileRole,
    ...(parameters && item.library === 'sshpk' ? { libraryVersion: item.libraryVersion } : {}),
    ...(parameterPolicy && item.confidence === 'static-call' ? {
      library: item.library, method: item.method,
      ...(item.algorithmRole === 'allowlist' ? { algorithmRole: 'allowlist' } : {}),
      ...(parameters ? { parameters } : {})
    } : configuredHash ? { library: item.library, method: item.method,
      parameters: { configuredHash, ...(parameters.curve ? { curve: parameters.curve } : {}) } } : {}),
    ...(Object.hasOwn(item, 'algorithmColumn') ? {
      algorithmColumn: Number.isSafeInteger(item.algorithmColumn) && item.algorithmColumn > 0 ? item.algorithmColumn : null
    } : {}),
    ...(Object.hasOwn(item, 'algorithmLocation') ? {
      algorithmLocation: item.algorithmLocation && Number.isSafeInteger(item.algorithmLocation.line) &&
        Number.isSafeInteger(item.algorithmLocation.column)
        ? { line: item.algorithmLocation.line, column: item.algorithmLocation.column } : null
    } : {}),
    ...(item.algorithm === null && Array.isArray(item.possibleAlgorithms)
      ? { possibleAlgorithms: item.possibleAlgorithms } : {}) };
}

export function summarizePolicyCheck(report, activePolicy = policy) {
  try {
    if (!validReport(report)) return unavailable();
    const operations = evaluate(report.operations.map(item => evidence(item, Boolean(activePolicy.parameterRules?.length))), activePolicy);
    const blocked = blockedOperations(operations).length;
    const possibleBlocked = operations.filter(item => item.algorithm === null &&
      item.possibleAlgorithmStatuses?.some(candidate => candidate.status === 'blocked')).length;
    const unresolved = operations.filter(item => item.algorithm === null || item.status === 'unknown').length;
    const lexicalOnly = unmatchedLexicalFindings(report.findings.map(item => evidence(item)), operations).length;
    const coverage = coverageEvidence(report);
    const coverageMetadataMissing = !Array.isArray(report.unsupportedFiles) ||
      !Array.isArray(report.scopeExclusions) || !Array.isArray(report.skipped) ||
      !Array.isArray(report.semanticSkipped) || !Array.isArray(report.lexicalSkipped) ||
      !Array.isArray(report.inventory?.warnings);
    const result = {
      schemaVersion: '1.0', status: 'available', policySource: activePolicy.sha256 ? 'operator' : 'built-in',
      policyVersion: activePolicy.version,
      reportedPolicyMatches: report.policyVersion === activePolicy.version &&
        report.policyBaseVersion === (activePolicy.baseVersion ?? activePolicy.version) &&
        report.policySha256 === (activePolicy.sha256 ?? null),
      outcome: blocked ? 'blocked' : 'inconclusive',
      counts: { operations: operations.length, blocked, possibleBlocked, unresolved, lexicalOnly },
      coverage: { analysisIncomplete: coverage.analysisIncomplete || coverageMetadataMissing,
        scopeLimited: coverage.scopeLimited, publicSpkiLimited: coverage.publicSpkiLimited },
      reportAuthenticityVerified: false, sourceRevalidated: false,
      approvalRequired: true, executionAuthorized: false
    };
    return Buffer.byteLength(JSON.stringify(result), 'utf8') <= 4096 ? result : unavailable();
  } catch {
    return unavailable();
  }
}
