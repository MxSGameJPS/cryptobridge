import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { coverageEvidence } from '../packages/core/coverage-evidence.js';
import { partitionScopes, validatePartition, compareEvidence } from './self-inventory-budget-research.js';

const root = fileURLToPath(new URL('../', import.meta.url));
const cli = join(root, 'packages/cli/index.js');

export function verifyBoundedLexicalRecovery(report, partitions) {
  assert.equal(report.coverage.truncated,true);
  assert.equal(report.findings.length,10000,'Unexpected global finding budget');
  assert.ok(report.lexicalSkipped.length>0);
  assert.ok(report.lexicalSkipped.every(row=>row.reason==='finding-limit'));
  assert.deepEqual(report.skipped,[]);
  assert.equal(report.coverage.timeLimitReached,false);
  assert.equal(report.coverage.entryLimitReached,false);
  assert.equal(report.coverage.enumerationLimitReached,false);
  assert.equal(partitions.length,2);
  for(const [i,scope] of ['non-review','review'].entries())validatePartition(partitions[i],scope);
  for(const field of ['filesRead','filesParsed','sourceBytes','configurationFiles','unsupportedSources']){
    assert.ok(Number.isSafeInteger(report.coverage[field]),field);
    assert.equal(partitions.reduce((n,p)=>n+p.coverage[field],0),report.coverage[field],field);
  }
  const equivalent=compareEvidence(report,partitions);
  for(const field of ['operationsEqual','semanticSkippedEqual','unsupportedFilesEqual','globalLexicalSubset'])assert.equal(equivalent[field],true,field);
  assert.ok(equivalent.additionalLexicalOccurrences>0,'No recovered lexical evidence');
  return equivalent;
}

export function escapeCoverage(report, partitions) {
  assert.equal(report.schemaVersion, '1.1');
  for (const field of ['operations', 'findings', 'skipped', 'semanticSkipped', 'lexicalSkipped', 'scopeExclusions', 'unsupportedFiles']) {
    assert.ok(Array.isArray(report[field]), field);
  }
  assert.ok(report.operations.length > 0, 'Self-inventory must retain detected operations');
  assert.ok(Array.isArray(report.inventory?.warnings), 'Missing inventory warnings collection');
  if(partitions!==undefined)verifyBoundedLexicalRecovery(report,partitions);
  else assert.equal(report.coverage?.truncated, false);
  assert.equal(coverageEvidence(report).analysisIncomplete, true);
  assert.ok(report.semanticSkipped.every(item => ['crypto-binding-escape', 'crypto-acquisition-unresolved'].includes(item?.reason) &&
    typeof item.file === 'string' && item.file.length > 0), 'Unexpected semantic coverage reason');
  const paths = report.semanticSkipped.map(item => item.file).sort();
  assert.equal(new Set(paths).size, paths.length, 'Duplicate escape coverage records');
  assert.ok(paths.includes('packages/bridge/webcrypto.js'), 'Missing known Web Crypto bridge escape');
  // EN: Remove only the known escape markers from a temporary validation projection, never from the report.
  // ES: Quitar solo los marcadores conocidos en una proyección temporal de validación, nunca del informe.
  // PT: Remover apenas os marcadores conhecidos em uma projeção temporária de validação, nunca do relatório.
  const projection=partitions===undefined ? report : {...report,coverage:{...report.coverage,truncated:false},lexicalSkipped:[]};
  assert.equal(coverageEvidence({ ...projection, semanticSkipped: [] }).analysisIncomplete, false,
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

function validateReport(report, partitions) {
  console.log(JSON.stringify({ semanticSkipped: report.semanticSkipped, skipped: report.skipped,
    lexicalSkipped: report.lexicalSkipped, inventoryWarnings: report.inventory?.warnings,
    truncated: report.coverage?.truncated, findingCount: report.findings.length, operationCount: report.operations.length, resolver: report.coverage?.resolver }));
  return escapeCoverage(report, partitions);
}

function main(destination) {
  const reportPath = join(destination, 'cryptobridge-report.json');
  const report = JSON.parse(invoke(['scan', '.'], reportPath));
  let partitions;
  if(report.coverage.truncated){
    partitions=partitionScopes(readdirSync(root)).map(scope=>{
      const args=['scan','.',...scope.exclude.flatMap(path=>['--exclude',path])];
      const partition=JSON.parse(invoke(args,join(destination,'cryptobridge-'+scope.name+'.json')));
      assert.equal(partition.schemaVersion,report.schemaVersion);
      assert.equal(partition.scannerBuild,report.scannerBuild);
      assert.equal(partition.policySha256,report.policySha256);
      assert.equal(partition.policyVersion,report.policyVersion);
      assert.equal(partition.inventory?.incomplete!==true,true);
      assert.deepEqual(partition.inventory?.warnings,[]);
      assert.equal(coverageEvidence({...partition,semanticSkipped:[]}).analysisIncomplete,false);
      return partition;
    });
    console.log(JSON.stringify({selfInventoryScopeRecovery:verifyBoundedLexicalRecovery(report,partitions),globalReportRemainsTruncated:true}));
  }
  const paths = validateReport(report,partitions);
  const bom = JSON.parse(invoke(['cbom', reportPath], join(destination, 'cryptobridge-cbom.json')));
  assert.equal(bom.properties.find(item => item.name === 'cryptobridge:coverage')?.value, 'incomplete or unknown');
  const xml = invoke(['cbom', reportPath, '--xml'], join(destination, 'cryptobridge-cbom.xml'));
  assert.ok(xml.includes('<property name="cryptobridge:coverage">incomplete or unknown</property>'));
  const plan = JSON.parse(invoke(['plan', '.'], join(destination, 'cryptobridge-plan.json')));
  assert.deepEqual(validateReport(plan,partitions), paths);
  assert.deepEqual(plan.coverage.truncated,report.coverage.truncated);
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
