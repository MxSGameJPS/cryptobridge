import { toCbom } from '../reports/cbom.js';
import { policy } from '../policy/index.js';
import { countCallSites } from '../core/call-sites.js';
import { unavailable } from './workspace.js';

const maxEvidence = 4096;
const maxResponseBytes = 4096;
const knownFamily = value => typeof value === 'string' && Object.hasOwn(policy.statuses, value);
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);

function validOperation(item) {
  return record(item) && item.confidence === 'static-call' &&
    typeof item.file === 'string' && item.file.length > 0 && item.file.length <= 1024 &&
    (item.algorithm === null || knownFamily(item.algorithm)) &&
    (item.possibleAlgorithms === undefined || Array.isArray(item.possibleAlgorithms) &&
      item.possibleAlgorithms.length <= 64 && item.possibleAlgorithms.every(knownFamily));
}

function projectOperation(item) {
  const parameters = record(item.parameters) ? {
    parameterSetIdentifier: item.parameters.parameterSetIdentifier,
    modulusLength: item.parameters.modulusLength,
    divisorLength: item.parameters.divisorLength,
    rsaPadding: item.parameters.rsaPadding,
    joseAlgorithm: item.parameters.joseAlgorithm,
    jweSuite: item.parameters.jweSuite,
    configuredHash: item.parameters.configuredHash,
    rsaScheme: item.parameters.rsaScheme,
    curve: item.parameters.curve
  } : undefined;
  return {
    file: 'redacted', confidence: 'static-call', algorithm: item.algorithm,
    purpose: item.purpose, library: item.library, method: item.method, algorithmRole: item.algorithmRole,
    parameters, possibleAlgorithms: item.possibleAlgorithms,
    possibleAlgorithmsIncomplete: item.possibleAlgorithmsIncomplete, part: item.part,
    libraryVersion: item.libraryVersion
  };
}

export function exportRegisteredCbom(report) {
  try {
    if (report?.schemaVersion !== '1.1' || !Array.isArray(report.operations) ||
        !Array.isArray(report.findings) || report.operations.length + report.findings.length > maxEvidence ||
        !report.operations.every(validOperation)) return unavailable();
    const missingCoverage = !record(report.coverage) || !Array.isArray(report.scopeExclusions) ||
      !Array.isArray(report.unsupportedFiles) || !Array.isArray(report.skipped) ||
      !Array.isArray(report.semanticSkipped) || !Array.isArray(report.lexicalSkipped) ||
      !Array.isArray(report.inventory?.warnings);
    const cbom = toCbom({
      schemaVersion: '1.1', operations: report.operations.map(projectOperation),
      findings: report.findings, coverage: missingCoverage ? { ...report.coverage, truncated: true } : report.coverage,
      scopeExclusions: report.scopeExclusions, unsupportedFiles: report.unsupportedFiles,
      skipped: report.skipped, semanticSkipped: report.semanticSkipped,
      lexicalSkipped: report.lexicalSkipped, inventory: report.inventory
    }, { includeLocations: false });
    cbom.properties = cbom.properties.filter(property =>
      !['cryptobridge:candidate-groups', 'cryptobridge:candidate-group-detail', 'cryptobridge:candidate-location-detail',
        'cryptobridge:static-operations', 'cryptobridge:resolved-operations', 'cryptobridge:algorithm-coverage'].includes(property.name));
    // EN: Redaction drops positions.
    // ES: La ocultación quita posiciones.
    // PT: A ocultação remove posições.
    for (const property of cbom.properties) {
      if (property.name === 'cryptobridge:static-call-sites') property.value = String(countCallSites(report.operations));
    }
    if (cbom.properties.some(property => property.name === 'cryptobridge:possible-algorithm-counts')) {
      cbom.properties.push({ name: 'cryptobridge:candidate-group-disclosure', value: 'omitted: minimized export' });
    }
    const result = {
      schemaVersion: '1.0', status: 'available', format: 'cyclonedx-json',
      cbom, reportAuthenticityVerified: false, sourceRevalidated: false,
      approvalRequired: true, executionAuthorized: false
    };
    return Buffer.byteLength(JSON.stringify(result), 'utf8') <= maxResponseBytes ? result : unavailable();
  } catch {
    return unavailable();
  }
}
