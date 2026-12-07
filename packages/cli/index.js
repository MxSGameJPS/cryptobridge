#!/usr/bin/env node
import { resolve } from 'node:path';
import { scan } from '../scanner/index.js';
import { evaluate, policy } from '../policy/index.js';
import { loadPolicy, blockedOperations } from '../policy/custom.js';
import { inventory } from '../inventory/index.js';
import { plan } from '../migration/index.js';
import { migrationWorklist } from '../migration/evidence.js';
import { capabilities } from '../providers/index.js';
import { compareReports, readReport } from '../reports/diff.js';
import { toCbom } from '../reports/cbom.js';
import { toCbomXml } from '../reports/cbom-xml.js';
import { laboratory } from '../laboratory/index.js';
import { benchmark } from '../laboratory/benchmark.js';

const [command, ...args] = process.argv.slice(2);
const print = value => console.log(JSON.stringify(value, null, 2));

function scanArguments(args) {
  let root = '.';
  let policyPath;
  let rootProvided = false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--policy' && !policyPath && args[i + 1] && !args[i + 1].startsWith('--')) {
      policyPath = args[++i];
    } else if (!rootProvided && !args[i].startsWith('--')) {
      root = args[i];
      rootProvided = true;
    } else {
      throw new Error('Unexpected scan argument');
    }
  }
  return { root: resolve(root), policyPath };
}

try {
  if (command === 'capabilities' && args.length === 0) {
    print(capabilities());
  } else if (command === 'lab' && args.length <= 1) {
    const report = laboratory(args.length ? Number(args[0]) : 5);
    print(report);
    if (report.results.some(item => item.status === 'failed')) process.exitCode = 1;
    else if (report.results.some(item => item.status !== 'passed')) process.exitCode = 2;
  } else if (command === 'benchmark' && args.length <= 4) {
    const [iterations = 100, warmup = 20, rounds = 3, messageBytes = 1024] = args.map(Number);
    const report = benchmark({ iterations, warmup, rounds, messageBytes });
    print(report);
    if (report.results.some(item => item.status !== 'passed')) process.exitCode = 2;
  } else if (command === 'cbom' && (args.length === 1 || (args.length === 2 && args[1] === '--xml'))) {
    const report = await readReport(args[0]);
    if (args[1] === '--xml') process.stdout.write(toCbomXml(report));
    else print(toCbom(report));
    if (!report.coverage || report.coverage.truncated || report.skipped?.length || report.semanticSkipped?.length || report.inventory?.warnings?.length) process.exitCode = 2;
  } else if (command === 'diff' && args.length === 2) {
    const difference = compareReports(await readReport(args[0]), await readReport(args[1]));
    print(difference);
    if (difference.warnings.length) process.exitCode = 2;
  } else if (['scan', 'plan', 'check'].includes(command)) {
    const { root, policyPath } = scanArguments(args);
    if (command === 'check' && !policyPath) throw new Error('check requires an explicit --policy file');
    const active = policyPath ? await loadPolicy(policyPath) : policy;
    const result = await scan(root);
    const dependencies = await inventory(root);
    const operations = evaluate(result.operations, active);
    const blocked = blockedOperations(operations);
    const possibleBlocked = operations.filter(item => item.algorithm === null &&
      item.possibleAlgorithmStatuses?.some(candidate => candidate.status === 'blocked'));
    const report = {
      schemaVersion: '1.1',
      policyVersion: active.version,
      policyBaseVersion: active.baseVersion ?? active.version,
      policySha256: active.sha256 ?? null,
      findings: evaluate(result.findings, active),
      operations,
      semanticSkipped: result.semanticSkipped,
      skipped: result.skipped,
      coverage: result.coverage,
      inventory: dependencies,
      ...(command === 'plan' ? { migration: plan([...result.findings, ...result.operations.filter(item => item.algorithm !== null)]) } : {}),
      ...(command === 'check' ? { blockedOperations: blocked, possibleBlockedOperations: possibleBlocked } : {}),
      limitations: 'Lexical indicators, selected static call evidence and npm metadata; not a security verdict.'
    };
    if (command === 'plan') report.worklist = migrationWorklist(report);
    print(report);
    if (result.skipped.length || result.semanticSkipped.length || result.coverage.truncated || dependencies.warnings.length) {
      process.exitCode = 2;
    } else if (command === 'check' && blocked.length) {
      process.exitCode = 1;
    } else if (command === 'check' && possibleBlocked.length) {
      process.exitCode = 2;
    }
  } else {
    throw new Error('Usage: scan|plan|check [directory] [--policy file], diff <before.json> <after.json>, cbom <report.json> [--xml], lab [iterations], benchmark [iterations] [warmup] [rounds] [messageBytes], or capabilities');
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}
