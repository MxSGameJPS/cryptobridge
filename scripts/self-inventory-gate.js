import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { coverageEvidence } from '../packages/core/coverage-evidence.js';

const root = fileURLToPath(new URL('../', import.meta.url));
const cli = join(root, 'packages/cli/index.js');

export function escapeCoverage(report) {
  assert.equal(report.schemaVersion, '1.1');
  for (const field of ['operations', 'findings', 'skipped', 'semanticSkipped', 'lexicalSkipped', 'scopeExclusions', 'unsupportedFiles']) {
    assert.ok(Array.isArray(report[field]), field);
  }
  assert.ok(report.operations.length > 0, 'Self-inventory must retain detected operations');
  assert.ok(Array.isArray(report.inventory?.warnings), 'Missing inventory warnings collection');
  assert.equal(report.coverage?.truncated, false);
  assert.equal(coverageEvidence(report).analysisIncomplete, true);
  assert.ok(report.semanticSkipped.every(item => ['crypto-binding-escape', 'crypto-acquisition-unresolved'].includes(item?.reason) &&
    typeof item.file === 'string' && item.file.length > 0), 'Unexpected semantic coverage reason');
  const paths = report.semanticSkipped.map(item => item.file).sort();
  assert.equal(new Set(paths).size, paths.length, 'Duplicate escape coverage records');
  assert.ok(paths.includes('packages/bridge/webcrypto.js'), 'Missing known Web Crypto bridge escape');
  // EN: Remove only the known escape markers from a temporary validation projection, never from the report.
  // ES: Quitar solo los marcadores conocidos en una proyección temporal de validación, nunca del informe.
  // PT: Remover apenas os marcadores conhecidos em uma projeção temporária de validação, nunca do relatório.
  assert.equal(coverageEvidence({ ...report, semanticSkipped: [] }).analysisIncomplete, false,
    'Additional incomplete-coverage causes are not permitted');
  return paths;
}

function invoke(args, output) {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd: root, encoding: 'utf8', timeout: 120000, maxBuffer: 32 * 1024 * 1024
  });
  writeFileSync(output, result.stdout ?? '');
  if (result.stderr) process.stderr.write(result.stderr);
  console.log(JSON.stringify({ command: args[0], status: result.status, output }));
  assert.ifError(result.error);
  assert.equal(result.status, 2, 'Expected explicit incomplete-coverage exit');
  return result.stdout;
}

function validateReport(report) {
  console.log(JSON.stringify({ semanticSkipped: report.semanticSkipped, skipped: report.skipped,
    lexicalSkipped: report.lexicalSkipped, inventoryWarnings: report.inventory?.warnings,
    truncated: report.coverage?.truncated, findingCount: report.findings.length, operationCount: report.operations.length, resolver: report.coverage?.resolver }));
  return escapeCoverage(report);
}

function main(destination) {
  const reportPath = join(destination, 'cryptobridge-report.json');
  const report = JSON.parse(invoke(['scan', '.'], reportPath));
  const paths = validateReport(report);
  const bom = JSON.parse(invoke(['cbom', reportPath], join(destination, 'cryptobridge-cbom.json')));
  assert.equal(bom.properties.find(item => item.name === 'cryptobridge:coverage')?.value, 'incomplete or unknown');
  const xml = invoke(['cbom', reportPath, '--xml'], join(destination, 'cryptobridge-cbom.xml'));
  assert.ok(xml.includes('<property name="cryptobridge:coverage">incomplete or unknown</property>'));
  const plan = JSON.parse(invoke(['plan', '.'], join(destination, 'cryptobridge-plan.json')));
  assert.deepEqual(validateReport(plan), paths);
  assert.equal(plan.worklist.analysisIncomplete, true);
  assert.equal(plan.worklist.review.state, 'investigation-required');
  assert.ok(plan.worklist.review.reasons.includes('analysis-incomplete'));
  assert.equal(plan.worklist.review.executionAuthorized, false);
  assert.equal(plan.reviewSnapshot.executionAuthorized, false);
  console.log(JSON.stringify({ escapeFiles: paths, cbomCoverage: 'incomplete or unknown',
    migrationReview: plan.worklist.review.state, executionAuthorized: false }));
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  assert.equal(process.argv.length, 3, 'Usage: node scripts/self-inventory-gate.js <output-directory>');
  main(resolve(process.argv[2]));
}
