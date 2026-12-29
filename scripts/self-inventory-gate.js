import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { apiClassification } from '../packages/scanner/crypto-api-catalog.js';
import { coverageEvidence } from '../packages/core/coverage-evidence.js';

const root = fileURLToPath(new URL('../', import.meta.url));
const cli = join(root, 'packages/cli/index.js');

// EN: The repository is covered in two parts, project and review evidence, each within the finding limit.
// ES: El repositorio se cubre en dos partes, proyecto y evidencia de revisión, cada una dentro del límite de hallazgos.
// PT: O repositório é coberto em duas partes, projeto e evidências de revisão, cada uma dentro do limite de achados.
const evidenceRoot = 'reviews';
const projectReasons = ['crypto-binding-escape', 'crypto-acquisition-unresolved', 'crypto-native-unsupported'];
const evidenceReasons = [...projectReasons, 'crypto-library-unsupported'];

function collections(report) {
  assert.equal(report.schemaVersion, '1.1');
  for (const field of ['operations', 'findings', 'skipped', 'semanticSkipped', 'lexicalSkipped', 'scopeExclusions', 'unsupportedFiles']) {
    assert.ok(Array.isArray(report[field]), field);
  }
  assert.ok(Array.isArray(report.inventory?.warnings), 'Missing inventory warnings collection');
  assert.equal(report.coverage?.truncated, false);
}

function semanticPaths(report, reasons) {
  assert.ok(report.semanticSkipped.every(item => reasons.includes(item?.reason) &&
    typeof item.file === 'string' && item.file.length > 0), 'Unexpected semantic coverage reason');
  for (const item of report.semanticSkipped) {
    if (item.reason === 'crypto-native-unsupported' || item.nativeCalls !== undefined) {
      assert.ok(Array.isArray(item.nativeCalls) && item.nativeCalls.length > 0 && item.nativeCalls.length <= 32,
        'Missing or unbounded native coverage evidence');
      assert.ok(item.nativeCalls.every(call => {
        const entry = apiClassification(call?.library, call?.method);
        return entry && entry.classification !== 'not-cryptographic' &&
          Number.isSafeInteger(call.line) && call.line > 0 && Number.isSafeInteger(call.column) && call.column > 0;
      }), 'Unexpected native coverage evidence');
    }
    assert.equal(item.nativeCallLimitReached, undefined, 'Unexpected native coverage truncation');
    assert.equal(item.suspectedTerms, undefined, 'Unexpected suspected package in self-inventory');
  }
  const paths = report.semanticSkipped.map(item => item.file).sort();
  assert.equal(new Set(paths).size, paths.length, 'Duplicate escape coverage records');
  return paths;
}

export function escapeCoverage(report) {
  collections(report);
  assert.ok(report.operations.length > 0, 'Self-inventory must retain detected operations');
  assert.deepEqual(report.scopeExclusions.filter(item => item.reason === 'explicit').map(item => item.path),
    [evidenceRoot], 'Only the separately scanned evidence directory may be excluded');
  assert.equal(coverageEvidence(report).analysisIncomplete, true);
  const paths = semanticPaths(report, projectReasons);
  assert.ok(report.semanticSkipped.every(item => item.libraries === undefined),
    'The project must not load unanalyzed libraries');
  assert.ok(paths.includes('packages/bridge/webcrypto.js'), 'Missing known Web Crypto bridge escape');
  // EN: Remove only the known escape markers from a temporary validation projection, never from the report.
  // ES: Quitar solo los marcadores conocidos en una proyección temporal de validación, nunca del informe.
  // PT: Remover apenas os marcadores conhecidos em uma projeção temporária de validação, nunca do relatório.
  assert.equal(coverageEvidence({ ...report, semanticSkipped: [] }).analysisIncomplete, false,
    'Additional incomplete-coverage causes are not permitted');
  return paths;
}

export function evidenceCoverage(report) {
  collections(report);
  assert.deepEqual(report.scopeExclusions.filter(item => item.reason === 'explicit'), []);
  const paths = semanticPaths(report, evidenceReasons);
  // EN: The evidence directory has no root manifest by design; every other cause still fails.
  // ES: El directorio de evidencias no tiene manifiesto raíz por diseño; cualquier otra causa falla.
  // PT: O diretório de evidências não tem manifesto raiz por desenho; qualquer outra causa reprova.
  assert.equal(coverageEvidence({ ...report, semanticSkipped: [] }, { ignoreMissingRootManifest: true }).analysisIncomplete, false,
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

function validateReport(report, validate = escapeCoverage) {
  console.log(JSON.stringify({ semanticSkipped: report.semanticSkipped, skipped: report.skipped,
    lexicalSkipped: report.lexicalSkipped, inventoryWarnings: report.inventory?.warnings,
    truncated: report.coverage?.truncated, findingCount: report.findings.length, operationCount: report.operations.length, resolver: report.coverage?.resolver }));
  return validate(report);
}

function main(destination) {
  const reportPath = join(destination, 'cryptobridge-report.json');
  const project = ['.', '--exclude', evidenceRoot];
  const report = JSON.parse(invoke(['scan', ...project], reportPath));
  const paths = validateReport(report);
  const bom = JSON.parse(invoke(['cbom', reportPath], join(destination, 'cryptobridge-cbom.json')));
  assert.equal(bom.properties.find(item => item.name === 'cryptobridge:coverage')?.value, 'incomplete or unknown');
  const xml = invoke(['cbom', reportPath, '--xml'], join(destination, 'cryptobridge-cbom.xml'));
  assert.ok(xml.includes('<property name="cryptobridge:coverage">incomplete or unknown</property>'));
  const plan = JSON.parse(invoke(['plan', ...project], join(destination, 'cryptobridge-plan.json')));
  assert.deepEqual(validateReport(plan), paths);
  assert.equal(plan.worklist.analysisIncomplete, true);
  assert.equal(plan.worklist.review.state, 'investigation-required');
  assert.ok(plan.worklist.review.reasons.includes('analysis-incomplete'));
  assert.equal(plan.worklist.review.executionAuthorized, false);
  assert.equal(plan.reviewSnapshot.executionAuthorized, false);
  const evidence = JSON.parse(invoke(['scan', evidenceRoot], join(destination, 'cryptobridge-reviews-report.json')));
  const evidencePaths = validateReport(evidence, evidenceCoverage);
  console.log(JSON.stringify({ escapeFiles: paths, evidenceFiles: evidencePaths.map(path => evidenceRoot + '/' + path),
    findings: { project: report.findings.length, evidence: evidence.findings.length }, cbomCoverage: 'incomplete or unknown',
    migrationReview: plan.worklist.review.state, executionAuthorized: false }));
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  assert.equal(process.argv.length, 3, 'Usage: node scripts/self-inventory-gate.js <output-directory>');
  main(resolve(process.argv[2]));
}
