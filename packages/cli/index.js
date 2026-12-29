#!/usr/bin/env node
import { unmatchedLexicalFindings } from '../scanner/evidence.js';
import { resolve, relative, isAbsolute, basename, join } from 'node:path';
import { homedir } from 'node:os';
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
import { renderReport, visibleText } from '../reports/html.js';
import { detectLanguage, summaryLines } from './summary.js';
import { checkDestination, isSavedReport, writeReport } from './write-report.js';
import { commands, explain, help, hint, route, suggest } from './help.js';
import { createProgress } from './progress.js';
import { session } from './prompt.js';
import { scanArguments } from './scan-arguments.js';

const [command, ...args] = route(process.argv.slice(2));
const savedReport = 'cryptobridge-report.html';
// The short-name package loads this file with the marker, so the update hint names the installed package.
const packageName = import.meta.url.endsWith('?launcher') ? 'cryptobridge' : manifest.name;
const print = value => console.log(JSON.stringify(value, null, 2));
let stage = 'arguments or operation';
let progress;

// Path of a file below the analyzed root, in report form; undefined when it is outside.
function inside(root, path) {
  const local = relative(root, path).split('\\').join('/');
  if (local && local !== '..' && !local.startsWith('../') && !isAbsolute(local)) return local;
}

// The progress line is erased before any message.
function fail(error) {
  progress?.clear();
  explain(error, stage, command);
  process.exitCode = command === 'check' ? 3 : 2;
}

// One analysis from arguments to output; the menu calls it again for another folder.
async function analyze({ root, policyPath, strict, output, lang, options }) {
  if (command === 'check' && !policyPath) {
    stage = 'missing explicit policy';
    throw new Error('check requires an explicit --policy file');
  }
  stage = 'policy input';
  const active = policyPath ? await loadPolicy(policyPath) : policy;
  if (policyPath) {
    const policyRelative = inside(root, resolve(policyPath));
    if (policyRelative && !options.exclude.includes(policyRelative)) options.exclude.push(policyRelative);
  }
  const destination = command === 'report' ? resolve(output ?? savedReport) : undefined;
  // An earlier report must not be read back; a name the scanner cannot take as a literal exclusion is left in.
  let ownOutput = destination && inside(root, destination);
  if (ownOutput && (/[\\:*?\[\]\x00-\x1f]/.test(ownOutput) || options.exclude.includes(ownOutput))) ownOutput = undefined;
  if (ownOutput) options.exclude.push(ownOutput);
  // The untouched report saved by report must not change the result of a later analysis.
  if (options.exclude.length < 128 && !options.exclude.includes(savedReport) &&
      await isSavedReport(join(root, savedReport))) options.exclude.push(savedReport);
  if (destination) {
    stage = 'report output';
    await checkDestination(destination);
  }
  stage = 'source analysis';
  const started = performance.now();
  if (command === 'report') {
    progress = createProgress({ output: process.stderr, isTTY: process.stderr.isTTY, env: process.env, lang: lang ?? detectLanguage() });
    options.onProgress = progress?.update;
  }
  const result = await scan(root, options);
  progress?.finish();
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
    auxiliaryOperations: result.auxiliaryOperations,
    auxiliaryOperationsTruncated: result.auxiliaryOperationsTruncated,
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
  if (command === 'report') {
    stage = 'report output';
    const view = { lang: lang ?? detectLanguage(), project: basename(root) || root, ownOutput };
    await writeReport(destination, renderReport(report, view));
    progress?.clear();
    console.log(summaryLines(report, { ...view, path: destination, version: manifest.version, packageName,
      isTTY: process.stdout.isTTY, color: process.stdout.isTTY && !('NO_COLOR' in process.env) }).join('\n'));
    return { report, ownOutput, destination };
  } else print(report);
  if (command === 'check' && blocked.length) {
    process.exitCode = 1;
  } else if (command !== 'report' && (incomplete || (command === 'check' && report.check.outcome === 'inconclusive'))) {
    process.exitCode = 2;
  }
}

try {
  if (['scan', 'check', 'plan'].includes(command) && process.stderr.isTTY) console.error('CryptoBridge ' + manifest.version);
  if (['--help', '-h'].includes(command) && args.length === 0) {
    console.log(help);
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
  } else if (['report', 'scan', 'plan', 'check'].includes(command)) {
    const parsed = scanArguments(command, args);
    const { stdin, stdout, env } = process;
    // Questions only for the bare command on a real terminal; anything a script would type never asks.
    if (process.argv.length === 2 && stdin.isTTY && stdout.isTTY && env.CI === undefined) {
      process.exitCode = await session({ input: stdin, output: stdout, env, lang: detectLanguage(), cwd: process.cwd(),
        home: homedir(), produce: folder => analyze({ ...scanArguments(command, []), root: folder, output: join(folder, savedReport) })
          .catch(fail) });
    } else await analyze(parsed);
  } else {
    console.error('CryptoBridge: ' + stage + ' failed.');
    if (!commands.includes(command)) {
      console.error('Unknown command: ' + visibleText(command).slice(0, 40));
      const similar = suggest(command);
      if (similar) console.error('Did you mean "' + similar + '"?');
    }
    console.error(hint);
    process.exitCode = 2;
  }
} catch (error) {
  fail(error);
}
