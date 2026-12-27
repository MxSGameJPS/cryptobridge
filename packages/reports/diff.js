import { coverageEvidence } from '../core/coverage-evidence.js';
import { staticParameterEvidence } from '../core/parameter-evidence.js';
import { readSource, decodeDocument } from '../core/read-source.js';

const fields = ['file', 'algorithm', 'library', 'method', 'purpose'];
const lexicalContexts = new Set(['comment', 'string', 'identifier', 'code', 'unknown']);
const fileRoles = new Set(['source', 'test', 'declaration', 'markup', 'configuration']);

function counts(report, section) {
  const map = new Map();
  if (!Array.isArray(report[section])) throw new Error('Invalid report section');
  for (const item of report[section]) {
    if (!item || typeof item.file !== 'string' || !Object.hasOwn(item, 'algorithm') ||
        fields.some(key => item[key] != null && typeof item[key] !== 'string')) {
      throw new Error('Invalid report evidence');
    }
    const candidates = item.algorithm === null && Array.isArray(item.possibleAlgorithms)
      ? [...new Set(item.possibleAlgorithms)].sort() : [];
    if (candidates.some(family => typeof family !== 'string' || !family.length || family.length > 128)) {
      throw new Error('Invalid possible algorithm evidence');
    }
    const key = JSON.stringify([...fields.map(field => item[field] ?? null),
      candidates, candidates.length > 0 && item.possibleAlgorithmsIncomplete === true,
      section === 'operations' ? staticParameterEvidence(item) ?? null : null,
      section === 'operations' && item.confidence === 'static-call' && item.algorithmRole === 'allowlist' ? 'allowlist' : null,
      section === 'findings' && lexicalContexts.has(item.context) ? item.context : null,
      section === 'findings' && fileRoles.has(item.fileRole) ? item.fileRole : null]);
    map.set(key, (map.get(key) ?? 0) + 1);
  }
  return map;
}

function compareSection(before, after, section) {
  const oldCounts = counts(before, section);
  const newCounts = counts(after, section);
  const changes = [];
  for (const key of [...new Set([...oldCounts.keys(), ...newCounts.keys()])].sort()) {
    const previous = oldCounts.get(key) ?? 0;
    const current = newCounts.get(key) ?? 0;
    if (previous === current) continue;
    const parsed = JSON.parse(key);
    const evidence = Object.fromEntries(fields.map((name, index) => [name, parsed[index]]));
    if (parsed[fields.length].length) {
      evidence.possibleAlgorithms = parsed[fields.length];
      evidence.possibleAlgorithmsIncomplete = parsed[fields.length + 1];
    }
    if (parsed[fields.length + 2]) evidence.parameters = parsed[fields.length + 2];
    if (parsed[fields.length + 3]) evidence.algorithmRole = parsed[fields.length + 3];
    if (parsed[fields.length + 4]) evidence.context = parsed[fields.length + 4];
    if (parsed[fields.length + 5]) evidence.fileRole = parsed[fields.length + 5];
    changes.push({ ...evidence, previous, current, change: current - previous });
  }
  return changes;
}

export function comparisonCoverageEvidence(report) {
  const coverage = coverageEvidence(report);
  return { ...coverage, analysisIncomplete: coverage.analysisIncomplete || !Array.isArray(report.scopeExclusions) };
}

export function compareReports(before, after) {
  if (!before || !after || before.schemaVersion !== '1.1' || after.schemaVersion !== '1.1') {
    throw new Error('Both reports must use schema 1.1');
  }
  const warnings = [];
  const scopeWarnings = [];
  if (before.policyVersion !== after.policyVersion || before.policySha256 !== after.policySha256 ||
      before.policyBaseVersion !== after.policyBaseVersion) warnings.push('Policy differs between reports');
  if (before.scannerVersion !== after.scannerVersion) warnings.push('Scanner version differs between reports');
  const validBuild = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  if (before.scannerBuild !== undefined || after.scannerBuild !== undefined) {
    if (!validBuild(before.scannerBuild) || !validBuild(after.scannerBuild)) {
      warnings.push('Scanner build identity missing or invalid');
    } else if (before.scannerBuild !== after.scannerBuild) {
      warnings.push('Scanner build differs between reports');
    }
  }
  for (const [label, report] of [['before', before], ['after', after]]) {
    const coverage = comparisonCoverageEvidence(report);
    if (coverage.analysisIncomplete || coverage.unsupportedSource || coverage.excludedScope || coverage.unreviewedExclusion) {
      warnings.push(label + ' report has incomplete or unknown coverage');
    }
    if (coverage.publicSpkiLimited) warnings.push(label + ' report reached a public SPKI analysis limit');
    if (coverage.configurationScope) {
      scopeWarnings.push(label + ' report includes configuration files without full semantic analysis');
    }
  }
  return {
    warnings,
    scopeWarnings,
    lexicalChanges: compareSection(before, after, 'findings'),
    operationChanges: compareSection(before, after, 'operations'),
    note: 'Compares counts per file and operation; line moves are ignored. Compare the same project and scanner build. Changes are not proof of security regressions.'
  };
}

export async function readReport(path) {
  return JSON.parse(await readSource(path, 16 * 1024 * 1024, undefined, { decode: decodeDocument }));
}
