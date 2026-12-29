import { isAbsolute } from 'node:path';

const aliases = new Map([['r', 'report'], ['s', 'scan'], ['c', 'check'], ['p', 'plan']]);
const informative = ['--help', '-h', '--version', '-v'];
const names = ['report', 'scan', 'check', 'plan', 'diff', 'cbom', 'lab', 'benchmark', 'capabilities'];
export const commands = [...names, ...informative];

// No argument, a folder written as a path, or a leading option all mean report.
export function route(argv) {
  const [first] = argv;
  if (first === undefined) return ['report'];
  const folder = first === '.' || first === '..' || /^\.\.?[\\/]/.test(first) || isAbsolute(first);
  if (folder || first.startsWith('-') && !informative.includes(first)) return ['report', ...argv];
  return [aliases.get(first) ?? first, ...argv.slice(1)];
}

function distance(a, b) {
  let row = [...Array(b.length + 1).keys()];
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) next[j] = Math.min(next[j - 1] + 1, row[j] + 1, row[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    row = next;
  }
  return row[b.length];
}

export function suggest(word) {
  if (word.length > 20) return undefined;
  const [best] = names.map(name => [distance(word, name), name]).sort((a, b) => a[0] - b[0]);
  return best[0] <= 2 ? best[1] : undefined;
}

export const help = `Find the cryptography used in a JavaScript or TypeScript project.

  cryptobridge              analyze this folder and write cryptobridge-report.html

Examples:
  cryptobridge report ./app --lang pt
  cryptobridge report ./app -o app.html
  cryptobridge scan ./app > app.json
  cryptobridge check ./app --policy policy.json

Commands (short form):
  report [dir] (r)      summary in the terminal and an HTML report
  scan [dir] (s)        full report as JSON
  check [dir] (c)       policy gate as JSON; needs an explicit --policy file
  plan [dir] (p)        migration worklist as JSON
  diff <before.json> <after.json>
  cbom <report.json>    CycloneDX export
  lab [iterations]
  benchmark [iterations] [warmup] [rounds] [messageBytes]
  capabilities [--probe-suites]

Options for report, scan, check and plan:
  --policy <file>                 --exclude <relative/path>
  --include-tests                 --no-include-tests
  --max-duration-ms <number>      --max-entries <number>
  --max-enumerated-entries <number>
  --max-operations <number>
Only report:  --output <file> (-o)   --lang en|pt|es
Only check:   --strict   --investigative
Only cbom:    --xml   --include-locations   --include-candidate-components
              --document-metadata
Other:        --help (-h)   --version (-v)

On a terminal: report shows progress and no argument asks what next; never in CI.
check requires an explicit --policy file.
Exit codes of check: 0 no violation detected, 1 blocked, 2 inconclusive, 3 error.
report exits with 0 when the file is written, even if parts could not be read,
and with 2 on error. For automation, use scan or check.`;

export const hint = 'Run "cryptobridge --help" to see the commands.';

// The short message for a failure at one stage. Paths are never echoed: error output often ends up in shared logs.
export function explain(error, stage, command) {
  const code = ['ENOENT', 'EACCES', 'EPERM', 'ENOTDIR', 'EISDIR', 'ELOOP', 'EBUSY', 'EMFILE', 'ENFILE', 'EINVAL'].includes(error?.code) ? error.code : null;
  console.error('CryptoBridge: ' + (stage === 'missing explicit policy' ? 'arguments or operation' : stage) + ' failed' + (code ? ' (' + code + ')' : '') + '.');
  if (stage === 'missing explicit policy') console.error('check requires an explicit --policy file; see --help.');
  if (stage === 'policy input' && error?.diagnostic) console.error(error.diagnostic);
  if (stage === 'report input') console.error('Provide a report as JSON, encoded in UTF-8 or UTF-16 with a byte order mark.');
  if (stage === 'policy input') console.error('Provide a readable policy JSON with a valid version and statuses; see --help.');
  if (stage === 'arguments or operation') console.error(hint);
  if (stage === 'report output' && error?.diagnostic) console.error(error.diagnostic);
  if (['ENOENT', 'ENOTDIR'].includes(code)) {
    if (stage === 'source analysis' && command === 'report') console.error('Folder not found. Check the path you typed.');
    if (stage === 'report output') console.error('The folder for the report was not found. Check --output.');
  }
}
