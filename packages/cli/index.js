#!/usr/bin/env node
import { unmatchedLexicalFindings } from '../scanner/evidence.js';
import { resolve, relative, isAbsolute } from 'node:path';
import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import manifest from '../../package.json' with { type: 'json' };
import { scan } from '../scanner/index.js';
import { evaluate, policy } from '../policy/index.js';
import { loadPolicy, blockedOperations } from '../policy/custom.js';
import { inventory } from '../inventory/index.js';
import { plan } from '../migration/index.js';
import { prepareMigrationReview } from '../migration/snapshot.js';
import { capabilities } from '../providers/index.js';
import { compareReports, readReport } from '../reports/diff.js';
import { coverageEvidence } from '../core/coverage-evidence.js';
import { countCallSites } from '../core/call-sites.js';
import { scannerBuild } from '../core/scanner-build.js';
import { toCbom } from '../reports/cbom.js';
import { toCbomXml } from '../reports/cbom-xml.js';
import { laboratory } from '../laboratory/index.js';
import { benchmark } from '../laboratory/benchmark.js';

const [command, ...args] = process.argv.slice(2);
const print = value => console.log(JSON.stringify(value, null, 2));
let stage = 'arguments or operation';
const usage = 'Usage: --help|-h, --version|-v, scan|plan|check [directory] [--policy file (required for check)] [--strict|--investigative (check only)] [--exclude relative/path] [--include-tests|--no-include-tests] [--max-duration-ms milliseconds] [--max-entries count] [--max-enumerated-entries count] [--max-operations count], diff <before.json> <after.json>, cbom <report.json> [--xml] [--include-locations] [--include-candidate-components] [--document-metadata], lab [iterations], benchmark [iterations] [warmup] [rounds] [messageBytes], or capabilities [--probe-suites]';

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
  let maxOperations;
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
    } else if (args[i] === '--max-operations' && maxOperations === undefined && /^\d+$/.test(args[i + 1] ?? '')) {
      maxOperations = Number(args[++i]);
      if (!Number.isSafeInteger(maxOperations) || maxOperations < 1 || maxOperations > 50000) throw new Error('Invalid operation budget');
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
  return { root: resolve(root), policyPath, strict, options: { exclude, includeTests, maxDurationMs, maxEntries, maxEnumeratedEntries, maxOperations } };
}

try {
  if (['--help', '-h'].includes(command) && args.length === 0) {
    console.log(usage);
    console.log('check requires an explicit --policy file; exit codes: 0 no violation detected, 1 blocked, 2 inconclusive, 3 error.');
  } else if (['--version', '-v'].includes(command) && args.length === 0) {
    console.log(manifest.version);
  } else if (command === 'capabilities' && (args.length === 0 || args.length === 1 && args[0] === '--probe-suites')) {
    print(capabilities({ probeSuites: args.length === 1 }));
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
  } else if (command === 'cbom' && (args.length >= 1 && args.length <= 5 && args.slice(1).every(flag => ['--xml', '--include-locations', '--include-candidate-components', '--document-metadata'].includes(flag)) && new Set(args.slice(1)).size === args.length - 1)) {
    stage = 'report input';
    const report = await readReport(args[0]);
    stage = 'CBOM export';
    const options = { includeLocations: args.includes('--include-locations'),
      includeCandidateComponents: args.includes('--include-candidate-components'),
      ...(args.includes('--document-metadata') ? { serialNumber: 'urn:uuid:' + randomUUID(), timestamp: new Date().toISOString() } : {}) };
    if (args.includes('--xml')) process.stdout.write(toCbomXml(report, options));
    else print(toCbom(report, options));
    const coverage = coverageEvidence(report);
    if (coverage.analysisIncomplete || coverage.unsupportedSource || coverage.unreviewedExclusion ||
        report.operations.some(item => typeof item.algorithm !== 'string' || !item.algorithm)) process.exitCode = 2;
  } else if (command === 'diff' && args.length === 2) {
    stage = 'report input';
    const before = await readReport(args[0]);
    const after = await readReport(args[1]);
    stage = 'report comparison';
    const difference = compareReports(before, after);
    print(difference);
    if (difference.warnings.length) process.exitCode = 2;
  } else if (['scan', 'plan', 'check'].includes(command)) {
    const { root, policyPath, strict, options } = scanArguments(args);
    if (command === 'check' && !policyPath) {
      stage = 'missing explicit policy';
      throw new Error('check requires an explicit --policy file');
    }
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
    const started = performance.now();
    const result = await scan(root, options);
    stage = 'dependency inventory';
    const remaining = Math.max(1, Math.floor((options.maxDurationMs ?? 30000) - (performance.now() - started)));
    const dependencies = await inventory(root, { maxDurationMs: remaining });
    stage = 'report generation';
    const operations = evaluate(result.operations, active);
    const blocked = blockedOperations(operations);
    const possibleBlocked = operations.filter(item => item.algorithm === null &&
      item.possibleAlgorithmStatuses?.some(candidate => candidate.status === 'blocked'));
    const explained = operations.filter(item => item.algorithm === null && item.closedWrapperCaller);
    const unresolved = operations.filter(item => !item.closedWrapperCaller && (item.algorithm === null || item.status === 'unknown'));
    const unresolvedParameters = operations.filter(item => item.parameterAssessment?.status === 'unknown').length;
    const lexicalOnly = unmatchedLexicalFindings(result.findings, operations);
    const advisoryComments = lexicalOnly.filter(item => item.context === 'comment' &&
      ['source', 'test', 'declaration'].includes(item.fileRole));
    const gateLexical = lexicalOnly.length - advisoryComments.length;
    const coverage = coverageEvidence({ ...result, inventory: dependencies }, {
      ignoreMissingRootManifest: command === 'check'
    });
    const unreviewedScope = coverage.unsupportedSource || coverage.unreviewedExclusion;
    const scopeLimited = Boolean(result.scopeExclusions.length || result.unsupportedFiles.length);
    const incomplete = coverage.analysisIncomplete || (command === 'check' && unreviewedScope);
    const report = {
      schemaVersion: '1.1',
      scannerVersion: manifest.version,
      scannerBuild: await scannerBuild(),
      policyVersion: active.version,
      policyBaseVersion: active.baseVersion ?? active.version,
      policySha256: active.sha256 ?? null,
      findings: evaluate(result.findings, active),
      operations,
      callSites: countCallSites(operations),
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
          ...(active.parameterRules?.length ? { unresolvedParameters } : {}),
          explainedWrapperBodies: explained.length,
          lexicalOnlyFindings: lexicalOnly.length,
          advisoryCommentFindings: advisoryComments.length,
          gateLexicalFindings: gateLexical,
          unreviewedExclusions: result.scopeExclusions.filter(item =>
            item.reason === 'generated-directory' || item.reason === 'symbolic-link' ||
            item.reason === 'infrastructure' && item.path.includes('/')).length,
          lexicalOnlyFamilies: [...new Set(lexicalOnly.map(item => item.algorithm))].sort(),
          outcome: blocked.length ? 'blocked'
            : incomplete || possibleBlocked.length || unresolvedParameters || (strict && (unresolved.length || gateLexical))
              ? 'inconclusive' : 'no-violation-detected'
        }
      } : {}),
      limitations: 'Lexical indicators, selected static call evidence and npm metadata; not a security verdict.'
    };
    if (command === 'plan') {
      const { worklist, snapshot } = prepareMigrationReview(report);
      report.worklist = worklist;
      report.reviewSnapshot = snapshot;
    }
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
  console.error('CryptoBridge: ' + (stage === 'missing explicit policy' ? 'arguments or operation' : stage) + ' failed' + (code ? ' (' + code + ')' : '') + '.');
  if (stage === 'missing explicit policy') console.error('check requires an explicit --policy file; see --help.');
  if (stage === 'policy input' && error?.diagnostic) console.error(error.diagnostic);
  if (stage === 'report input') console.error('Provide a report as JSON, encoded in UTF-8 or UTF-16 with a byte order mark.');
  if (stage === 'policy input') console.error('Provide a readable policy JSON with a valid version and statuses; see --help.');
  if (stage === 'arguments or operation') console.error(usage);
  process.exitCode = command === 'check' ? 3 : 2;
}
