import { coverageEvidence } from '../core/coverage-evidence.js';
import { staticParameterEvidence } from '../core/parameter-evidence.js';
import { unmatchedLexicalFindings } from '../scanner/evidence.js';
import { operationReview, worklistReview } from './review.js';

const actions = new Map([
  ['signature', 'Confirm the signature format, verifier support, key distribution and protocol negotiation.'],
  ['verification', 'Inventory accepted algorithms and existing signed data before changing verifier policy.'],
  ['key-agreement', 'Review the complete key establishment protocol, authentication and key derivation.'],
  ['encapsulation', 'Review the recipient public key, parameter set, ciphertext format, authentication and shared-secret derivation.'],
  ['decapsulation', 'Review private key custody, accepted ciphertext formats, failure handling and shared-secret derivation.'],
  ['key-derivation', 'Review input secrets, context separation and the complete derivation protocol.'],
  ['password-hashing', 'Review the work factor, password length handling and compatibility with stored hashes.'],
  ['password-verification', 'Inventory stored hash formats and plan rehashing before changing verification.'],
  ['salt-generation', 'Confirm the random source, the work factor and that each salt is used once.'],
  ['key-generation', 'Identify consumers, key storage, rotation and required key formats.'],
  ['key-import', 'Verify key provenance, permitted usage and format compatibility.'],
  ['key-export', 'Review who receives the exported key, its format, protection in transit and at rest.'],
  ['key-management', 'Review key establishment or wrapping, recipient compatibility, key lifecycle and the content encryption protocol.'],
  ['key-wrap', 'Review wrapping key custody, algorithm parameters and recipient key recovery.'],
  ['key-unwrap', 'Review wrapping key custody, accepted formats and the imported key algorithm.'],
  ['hash', 'Determine whether the digest protects security or serves a non-security purpose.'],
  ['mac', 'Review the MAC construction, key lifecycle and protocol compatibility.'],
  ['encryption', 'Review the protocol, authenticated encryption requirements and nonce handling.'],
  ['decryption', 'Inventory existing ciphertext and retention requirements before changing readers.'],
  ['signature-digest', 'Determine the signing key type and signature encoding; a digest alone does not identify the signature scheme.'],
  ['verification-digest', 'Determine the verification key type and signature encoding.']
]);

export function migrationWorklist(report) {
  const groups = new Map();
  for (const operation of report.operations ?? []) {
    const { file, library, method, purpose, algorithm, status, risk, policyContext } = operation;
    const candidates = algorithm === null && operation.possibleAlgorithms?.length
      ? {
          possibleAlgorithms: operation.possibleAlgorithms,
          possibleAlgorithmsIncomplete: operation.possibleAlgorithmsIncomplete === true,
          ...(operation.possibleAlgorithmStatuses ? {
            possibleAlgorithmStatuses: operation.possibleAlgorithmStatuses
          } : {})
        } : {};
    const parameters = staticParameterEvidence(operation);
    const hash = operation.configuredHashAssessment;
    const configuredHashAssessment = parameters?.configuredHash && hash?.algorithm === parameters.configuredHash &&
      ['review', 'verify-context', 'blocked', 'unknown'].includes(hash.status)
      ? { algorithm: hash.algorithm, status: hash.status,
          ...(['high', 'elevated', 'context-dependent', 'unknown'].includes(hash.risk) ? { risk: hash.risk } : {}),
          ...(hash.policyContext === purpose ? { policyContext: purpose } : {}) } : undefined;
    const algorithmRole = operation.confidence === 'static-call' && operation.algorithmRole === 'allowlist'
      ? 'allowlist' : undefined;
    const key = JSON.stringify([file, library, method, purpose, algorithm, status, risk, policyContext, candidates, parameters, algorithmRole, configuredHashAssessment]);
    if (!groups.has(key)) {
      groups.set(key, {
        file, library, method, purpose, algorithm, status, ...candidates,
        ...(parameters ? { parameters } : {}),
        ...(configuredHashAssessment ? { configuredHashAssessment } : {}),
        ...(algorithmRole ? { algorithmRole } : {}),
        ...(risk ? { risk } : {}),
        ...(policyContext ? { policyContext } : {}),
        priority: algorithm == null ? 'investigate'
          : status === 'blocked' ? 'policy-review' : 'review',
        action: algorithmRole === 'allowlist'
          ? 'Review accepted algorithms and protocol constraints; an allowlist is not evidence of the algorithm actually used.'
          : actions.get(purpose) ?? 'Determine the actual cryptographic operation.',
        locations: [],
        approvalRequired: true
      });
    }
    const item = groups.get(key);
    item.locations.push({ line: operation.line, column: operation.column });
  }

  const operations = [...groups.entries()].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    .map(([, item]) => ({
      ...item,
      review: operationReview(item),
      locations: item.locations.sort((a, b) => a.line - b.line || a.column - b.column)
    }));
  const unmatched = unmatchedLexicalFindings(report.findings ?? [], report.operations ?? []);
  const lexicalOnly = [...new Set(unmatched.map(item => item.algorithm))].sort();
  const lexicalGroups = new Map();
  for (const finding of unmatched) {
    const context = finding.context ?? 'unknown';
    const fileRole = finding.fileRole ?? 'unknown';
    const key = JSON.stringify([finding.algorithm, context, fileRole]);
    const group = lexicalGroups.get(key) ?? { algorithm: finding.algorithm, context, fileRole, count: 0 };
    group.count++;
    lexicalGroups.set(key, group);
  }
  const lexicalContexts = [...lexicalGroups.entries()].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    .map(([, item]) => item);
  const usedLibraries = new Set((report.operations ?? [])
    .filter(item => item.confidence === 'static-call').map(item => item.library));
  const dependencies = [
    ...(report.inventory?.resolved ?? []).map(item => ({
      name: item.name, location: item.location,
      ...(typeof item.version === 'string' ? { version: item.version } : {}),
      source: 'lockfile-resolution', usageDetected: usedLibraries.has(item.name),
      action: 'Review package usage, supported upgrade paths and protocol compatibility.'
    })),
    ...(report.inventory?.dependencies ?? []).map(item => ({
      name: item.name, range: item.range, section: item.section,
      ...(item.workspace ? { workspace: item.workspace } : {}),
      location: item.workspace ? item.workspace + '/package.json' : 'package.json',
      source: 'manifest', usageDetected: usedLibraries.has(item.name),
      action: 'Confirm dependency placement, installed version and usage before planning changes.'
    }))
  ];
  const coverage = coverageEvidence(report);
  const incomplete = coverage.analysisIncomplete || coverage.scopeLimited;
  const rootManifestReviewOnly = !coverage.analysisIncomplete && !coverage.unreviewedExclusion &&
    !coverage.excludedScope && Array.isArray(report.unsupportedFiles) &&
    report.unsupportedFiles.length === 1 &&
    report.unsupportedFiles[0]?.file === 'package.json' &&
    report.unsupportedFiles[0]?.kind === 'configuration' &&
    ['dependencies', 'resolved', 'warnings', 'workspaces', 'lockfiles'].every(field =>
      Array.isArray(report.inventory?.[field])) &&
    report.inventory.warnings.length === 0;

  return {
    operations,
    lexicalOnly,
    lexicalContexts,
    dependencies,
    ...(report.inventory?.lockfilePackages ? {
      lockfilePackages: report.inventory.lockfilePackages.map(item => ({
        name: item.name, version: item.version, file: item.file,
        action: 'Review lockfile evidence and confirm the actual dependency path before migration.'
      }))
    } : {}),
    review: worklistReview({ operations, lexicalContexts, dependencies, coverage, report, rootManifestReviewOnly }),
    incomplete,
    analysisIncomplete: coverage.analysisIncomplete,
    scopeLimited: coverage.scopeLimited,
    ...(rootManifestReviewOnly ? { rootManifestReviewOnly: true } : {}),
    note: 'Review worklist only. No automatic replacements, key changes or production deployment. Priority reflects evidence and explicit policy, not vulnerability severity.'
  };
}
