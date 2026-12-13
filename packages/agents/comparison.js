import { compareReports } from '../reports/diff.js';
import { coverageEvidence } from '../core/coverage-evidence.js';
import { unavailable } from './workspace.js';

const maxEvidence = 4096;
const fields = ['file', 'algorithm', 'library', 'method', 'purpose'];
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const label = value => typeof value === 'string' && value.length > 0 && value.length <= 128;

function boundedReport(report) {
  if (!report || report.schemaVersion !== '1.1' ||
      !Array.isArray(report.findings) || !Array.isArray(report.operations) ||
      report.findings.length + report.operations.length > maxEvidence) return false;
  return [report.findings, report.operations].every(items => items.every(item =>
    item && typeof item.file === 'string' && item.file.length > 0 &&
    fields.every(field => item[field] == null || typeof item[field] === 'string' && item[field].length <= 1024) &&
    (item.possibleAlgorithms === undefined || Array.isArray(item.possibleAlgorithms) &&
      item.possibleAlgorithms.length <= 64 &&
      item.possibleAlgorithms.every(value => label(value)))));
}

function provenance(before, after) {
  const scannerKnown = [before, after].every(report => label(report.scannerVersion) && digest(report.scannerBuild));
  const policyKnown = [before, after].every(report => label(report.policyVersion) &&
    label(report.policyBaseVersion) && (report.policySha256 === null || digest(report.policySha256)));
  return {
    scanner: !scannerKnown ? 'unknown' : before.scannerVersion === after.scannerVersion &&
      before.scannerBuild === after.scannerBuild ? 'matching' : 'different',
    policy: !policyKnown ? 'unknown' : before.policyVersion === after.policyVersion &&
      before.policyBaseVersion === after.policyBaseVersion &&
      before.policySha256 === after.policySha256 ? 'matching' : 'different'
  };
}

function summarize(changes) {
  const result = { changedGroups: changes.length, addedOccurrences: 0, removedOccurrences: 0 };
  for (const item of changes) {
    if (item.change > 0) result.addedOccurrences += item.change;
    else result.removedOccurrences -= item.change;
  }
  return result;
}

function coverage(report) {
  const value = coverageEvidence(report);
  return { analysisIncomplete: value.analysisIncomplete, scopeLimited: value.scopeLimited,
    publicSpkiLimited: value.publicSpkiLimited, unreviewedExclusion: value.unreviewedExclusion };
}

export function summarizeReportComparison(before, after) {
  try {
    if (!boundedReport(before) || !boundedReport(after)) return unavailable();
    const diff = compareReports(before, after);
    const result = {
      schemaVersion: '1.0', status: 'available',
      provenance: provenance(before, after),
      coverage: { before: coverage(before), after: coverage(after) },
      lexical: summarize(diff.lexicalChanges),
      operations: summarize(diff.operationChanges),
      projectIdentityVerified: false, securityRegressionEstablished: false,
      approvalRequired: true, executionAuthorized: false
    };
    return Buffer.byteLength(JSON.stringify(result), 'utf8') <= 4096 ? result : unavailable();
  } catch {
    return unavailable();
  }
}
