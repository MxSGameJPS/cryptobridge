import { resolve } from 'node:path';

// The options shared by report, scan, plan and check.
export function scanArguments(command, args) {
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
  let output;
  let lang;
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
    } else if (command === 'report' && ['--output', '-o'].includes(args[i]) && output === undefined &&
        args[i + 1] && !args[i + 1].startsWith('-')) {
      output = args[++i];
    } else if (command === 'report' && args[i] === '--lang' && lang === undefined && ['en', 'pt', 'es'].includes(args[i + 1])) {
      lang = args[++i];
    } else if (!rootProvided && !args[i].startsWith(command === 'report' ? '-' : '--') && args[i] !== '-o') {
      root = args[i];
      rootProvided = true;
    } else {
      throw new Error('Unexpected scan argument');
    }
  }
  return { root: resolve(root), policyPath, strict, output, lang, options: { exclude, includeTests, maxDurationMs, maxEntries, maxEnumeratedEntries, maxOperations } };
}
