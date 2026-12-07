#!/usr/bin/env node
import { resolve, relative, isAbsolute } from 'node:path';
import { randomUUID } from 'node:crypto';
import manifest from '../../package.json' with { type: 'json' };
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
let stage = 'arguments or operation';
const usage = 'Usage: scan|plan|check [directory] [--policy file] [--strict|--investigative (check only)] [--exclude relative/path] [--include-tests|--no-include-tests] [--max-duration-ms milliseconds] [--max-entries count] [--max-enumerated-entries count], diff <before.json> <after.json>, cbom <report.json> [--xml] [--include-locations] [--document-metadata], lab [iterations], benchmark [iterations] [warmup] [rounds] [messageBytes], or capabilities';

function scanArguments(args) {
  let root = '.';
  let policyPath;
  let rootProvided = false;
  let strict = command === 'check';
  let modeProvided = false;
  const exclude = [];
  let includeTests;
  let maxDurationMs;
  let maxEntries;
  let maxEnumeratedEntries;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--policy' && !policyPath && args[i + 1] && !args[i + 1].startsWith('--')) {
      policyPath = args[++i];
    } else if (args[i] === '--exclude' && args[i + 1] && !args[i + 1].startsWith('--')) {
      exclude.push(args[++i]);
    } else if (['--include-tests', '--no-include-tests'].includes(args[i]) && includeTests === undefined) {
      includeTests = args[i] === '--include-tests';
    } else if (args[i] === '--max-duration-ms' && maxDurationMs === undefined && /^\d+$/.test(args[i + 1] ?? '')) {
      maxDurationMs = Number(args[++i]);
    } else if (args[i] === '--max-entries' && maxEntries === undefined && /^\d+$/.test(args[i + 1] ?? '')) {
      maxEntries = Number(args[++i]);
      if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || maxEntries > 50000) throw new Error('Invalid entry budget');
    } else if (args[i] === '--max-enumerated-entries' && maxEnumeratedEntries === undefined && /^\d+$/.test(args[i + 1] ?? '')) {
      maxEnumeratedEntries = Number(args[++i]);
      if (!Number.isSafeInteger(maxEnumeratedEntries) || maxEnumeratedEntries < 1 || maxEnumeratedEntries > 50000) throw new Error('Invalid enumeration budget');
    } else if (['--strict', '--investigative'].includes(args[i]) && command === 'check' && !modeProvided) {
      strict = args[i] === '--strict';
      modeProvided = true;
    } else if (!rootProvided && !args[i].startsWith('--')) {
      root = args[i];
      rootProvided = true;
    } else {
      throw new Error('Unexpected scan argument');
    }
  }
  return { root: resolve(root), policyPath, strict, options: { exclude, includeTests, maxDurationMs, maxEntries, maxEnumeratedEntries } };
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
  } else if (command === 'cbom' && (args.length >= 1 && args.length <= 4 && args.slice(1).every(flag => ['--xml', '--include-locations', '--document-metadata'].includes(flag)) && new Set(args.slice(1)).size === args.length - 1)) {
    stage = 'report input';
    const report = await readReport(args[0]);
    stage = 'CBOM export';
    const options = { includeLocations: args.includes('--include-locations'),
      ...(args.includes('--document-metadata') ? { serialNumber: 'urn:uuid:' + randomUUID(), timestamp: new Date().toISOString() } : {}) };
    if (args.includes('--xml')) process.stdout.write(toCbomXml(report, options));
    else print(toCbom(report, options));
    if (!report.coverage || report.coverage.truncated || report.skipped?.length || report.semanticSkipped?.length || report.inventory?.warnings?.length) process.exitCode = 2;
  } else if (command === 'diff' && args.length === 2) {
    stage = 'report comparison';
    const difference = compareReports(await readReport(args[0]), await readReport(args[1]));
    print(difference);
    if (difference.warnings.length) process.exitCode = 2;
  } else if (['scan', 'plan', 'check'].includes(command)) {
    const { root, policyPath, strict, options } = scanArguments(args);
    if (command === 'check' && !policyPath) throw new Error('check requires an explicit --policy file');
    stage = 'policy input';
    const active = policyPath ? await loadPolicy(policyPath) : policy;
    if (policyPath) {
      const policyRelative = relative(root, resolve(policyPath)).split('\\').join('/');
      if (policyRelative && policyRelative !== '..' && !policyRelative.startsWith('../') &&
          !isAbsolute(policyRelative) && !options.exclude.includes(policyRelative)) {
        options.exclude.push(policyRelative);
      }
    }
    stage = 'source analysis';
    const result = await scan(root, options);
    stage = 'dependency inventory';
    const dependencies = await inventory(root);
    stage = 'report generation';
    const operations = evaluate(result.operations, active);
    const blocked = blockedOperations(operations);
    const possibleBlocked = operations.filter(item => item.algorithm === null &&
      item.possibleAlgorithmStatuses?.some(candidate => candidate.status === 'blocked'));
    const unresolved = operations.filter(item => item.algorithm === null || item.status === 'unknown');
    const knownSites = new Set(operations.filter(item => item.algorithm !== null)
      .map(item => JSON.stringify([item.file, item.line, item.algorithm])));
    const lexicalOnly = result.findings.filter(item =>
      !knownSites.has(JSON.stringify([item.file, item.line, item.algorithm])));
    const unreviewedScope = result.unsupportedFiles.some(item => item.kind === 'source-format') ||
      result.scopeExclusions.some(item => ['generated-directory', 'symbolic-link'].includes(item.reason));
    const scopeLimited = Boolean(result.scopeExclusions.length || result.unsupportedFiles.length);
    const incomplete = Boolean((command === 'check' && unreviewedScope) || result.skipped.length || result.semanticSkipped.length ||
      result.coverage.truncated || dependencies.warnings.some(warning =>
        command !== 'check' || warning !== 'No root package.json'));
    const report = {
      schemaVersion: '1.1',
      scannerVersion: manifest.version,
      policyVersion: active.version,
      policyBaseVersion: active.baseVersion ?? active.version,
      policySha256: active.sha256 ?? null,
      findings: evaluate(result.findings, active),
      operations,
      semanticSkipped: result.semanticSkipped,
      skipped: result.skipped,
      lexicalSkipped: result.lexicalSkipped,
      coverage: result.coverage,
      scopeExclusions: result.scopeExclusions,
      unsupportedFiles: result.unsupportedFiles,
      inventory: dependencies,
      ...(command === 'plan' ? { migration: plan([...result.findings, ...result.operations.filter(item => item.algorithm !== null)]) } : {}),
      ...(command === 'check' ? {
        blockedOperations: blocked,
        possibleBlockedOperations: possibleBlocked,
        check: {
          mode: strict ? 'strict' : 'investigative',
          incomplete,
          scopeLimited,
          unresolvedOperations: unresolved.length,
          lexicalOnlyFindings: lexicalOnly.length,
          lexicalOnlyFamilies: [...new Set(lexicalOnly.map(item => item.algorithm))].sort(),
          outcome: blocked.length ? 'blocked'
            : incomplete || possibleBlocked.length || (strict && (unresolved.length || lexicalOnly.length))
              ? 'inconclusive' : 'no-violation-detected'
        }
      } : {}),
      limitations: 'Lexical indicators, selected static call evidence and npm metadata; not a security verdict.'
    };
    if (command === 'plan') report.worklist = migrationWorklist(report);
    print(report);
    if (command === 'check' && blocked.length) {
      process.exitCode = 1;
    } else if (incomplete || (command === 'check' && report.check.outcome === 'inconclusive')) {
      process.exitCode = 2;
    }
  } else {
    throw new Error(usage);
  }
} catch (error) {
  const code = ['ENOENT', 'EACCES', 'EPERM', 'ENOTDIR', 'EISDIR', 'ELOOP', 'EBUSY', 'EMFILE', 'ENFILE', 'EINVAL'].includes(error?.code) ? error.code : null;
  console.error('CryptoBridge: ' + stage + ' failed' + (code ? ' (' + code + ')' : '') + '.');
  if (stage === 'arguments or operation') console.error(usage);
  process.exitCode = command === 'check' ? 3 : 2;
}
