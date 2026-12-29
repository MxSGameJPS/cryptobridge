import { readFile, writeFile, mkdir, rm } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import assert from 'node:assert/strict';
import { compareCliBridge } from './claude-cli-bridge-check.js';

const out = process.argv[2];
if (!out) throw new Error('Supply evidence output directory');
await mkdir(out, { recursive: true });
const dir = fileURLToPath(new URL('../reviews/claude-opus-evidence/', import.meta.url));

function run(file, ...args) {
  const result = spawnSync(process.execPath, [join(dir, file), ...args], {
    encoding: 'utf8', timeout: 120000, maxBuffer: 8 * 1024 * 1024
  });
  if (result.error) throw result.error;
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}
const discovery = run('discovery-probes.mjs', '--json');
assert.equal(discovery.status, 0, discovery.stderr);
const rows = JSON.parse(discovery.stdout);
assert.equal(rows.length, 71);
await writeFile(join(out, 'discovery-original.json'), discovery.stdout);
const tally = rows.reduce((m, row) => {
  const verdict = row.verdict.split('(')[0];
  m[verdict] = (m[verdict] ?? 0) + 1;
  return m;
}, {});
console.log('Original Discovery verdicts:', JSON.stringify(tally));
for (const row of rows) console.log(row.id, row.verdict, row.operations, row.lexical);

const dispositions = new Map([
  ['FN-06', ['PARTIAL(op-unresolved)', 'createCipheriv:3DES:review', ['3DES'], 'Historical expectation groups Triple DES under DES; preserve distinct families.']],
  ['FN-15', ['FAIL(wrong-resolution)', 'createDiffieHellman:DH:review', ['-'], 'Historical expectation left the family unknown; the called function itself names Diffie-Hellman.']],
  ['FN-36', ['FAIL(FN)', '-', ['3DES', 'RC4', 'Blowfish'], 'Historical expectation requests DES for Triple DES lexical evidence.']],
  ['FP-01', ['FAIL(FP)', '-', ['RSA'], 'Retain comment evidence separately from static operations.']],
  ['FP-02', ['FAIL(FP)', '-', ['RSA'], 'Retain string evidence without asserting a cryptographic operation.']],
  ['FP-04', ['FAIL(FP)', '-', ['P-256', 'RSA', 'MD5'], 'Retain declaration-file lexical evidence with source role.']],
  ['FP-05', ['FAIL(FP)', 'createHash:SHA-1:review', ['SHA-1'], 'Test code remains in default inventory; explicit test exclusion is available.']],
  ['OK-24', ['PASS', 'createHash:MD5:review', ['MD5'], 'Static discovery follows the unique extensionless source; native ESM runtime rejection remains covered separately.']],
  ['OK-28', ['FAIL(FN; lexical-only)', '-', ['MD5'], 'Malformed source retains lexical evidence without claiming a resolved semantic operation.']]
]);
const expectedIds = [
  ...Array.from({ length: 38 }, (_, index) => 'FN-' + String(index + 1).padStart(2, '0')),
  ...Array.from({ length: 5 }, (_, index) => 'FP-' + String(index + 1).padStart(2, '0')),
  ...Array.from({ length: 28 }, (_, index) => 'OK-' + String(index + 1).padStart(2, '0'))
];
assert.deepEqual(rows.map(row => row.id).sort(), expectedIds.sort(), 'Original probe identities changed');
const residuals = [];
const unexpected = [];
for (const row of rows) {
  const expected = dispositions.get(row.id);
  if (!expected) {
    if (row.verdict !== 'PASS') unexpected.push({ id: row.id, verdict: row.verdict });
    continue;
  }
  const [verdict, operations, lexical, reason] = expected;
  const matches = row.verdict === verdict && row.operations === operations &&
    JSON.stringify(row.lexical.split(',').sort()) === JSON.stringify([...lexical].sort()) &&
    (row.id !== 'OK-28' || row.semanticSkipped === 'parse-error');
  residuals.push({ ...row, reason, matches, ownerAcceptance: 'pending' });
  if (!matches) unexpected.push({ id: row.id, verdict: row.verdict, reason: 'Residual evidence differs from documented disposition' });
}
await writeFile(join(out, 'discovery-dispositions.json'), JSON.stringify({
  historicalTally: tally, residuals, unexpected,
  note: 'Evidence regression check of the current replay only. The OK-24 disposition now expects unique static resolution; original probes and archived evidence remain unchanged. Owner acceptance is separate.'
}, null, 2));
assert.deepEqual(unexpected, [], 'Original probe evidence changed; review before accepting a new baseline');
console.log('Discovery probe dispositions verified:', residuals.length, '; archived evidence unchanged; owner acceptance pending.');

const original = run('cli-bridge-probes.mjs');
await writeFile(join(out, 'cli-bridge-original.json'), JSON.stringify(original, null, 2));
const source = await readFile(join(dir, 'cli-bridge-probes.mjs'), 'utf8');
const marker = "  const b = createBridge({ allowedSuites: ['ed25519'], provider: evil });";
const end = source.indexOf('\n}', source.indexOf(marker));
assert.ok(source.includes(marker) && end >= 0);
const start = source.indexOf(marker);
const adapted = source.slice(0, start) + [
  '  let accepted = false;',
  '  try {',
  "    createBridge({ allowedSuites: ['ed25519'], provider: evil });",
  '    accepted = true;',
  '  } catch (error) {',
  '    if (!(error instanceof TypeError)) throw error;',
  "    log('B-06', 'incomplete custom provider', 'rejected: ' + error.message, 'rejected at construction');",
  '  }',
  "  if (accepted) log('B-06', 'incomplete custom provider', 'accepted at construction', 'rejected at construction');"
].join('\n') + source.slice(end);
const replayPrefix = 'CRYPTOBRIDGE_REPLAY_ROWS ';
const structured = adapted + "\nconsole.log('CRYPTOBRIDGE_REPLAY_ROWS ' + JSON.stringify(out));\n";
const gateMarker = "[cli, 'check', dir, '--policy', examplePolicy]";
assert.ok(structured.includes(gateMarker));
const temporary = '.revalidation-' + process.pid + '.mjs';
try {
  for (const [mode, script] of [
    ['investigative', structured.replace(gateMarker, "[cli, 'check', dir, '--policy', examplePolicy, '--investigative']")],
    ['strict', structured.replace(gateMarker, "[cli, 'check', dir, '--policy', examplePolicy, '--strict']")]
  ]) {
    await writeFile(join(dir, temporary), script, { flag: 'wx' });
    const result = run(temporary);
    await rm(join(dir, temporary));
    await writeFile(join(out, 'cli-bridge-' + mode + '.json'), JSON.stringify(result, null, 2));
    assert.equal(result.status, 0, result.stderr);
    const lines = result.stdout.split('\n');
    const evidence = lines.filter(line => line.startsWith(replayPrefix));
    assert.equal(evidence.length, 1, 'Expected one structured replay record');
    const report = compareCliBridge(JSON.parse(evidence[0].slice(replayPrefix.length)), mode);
    await writeFile(join(out, 'cli-bridge-comparisons-' + mode + '.json'), JSON.stringify(report, null, 2));
    console.log(mode + ':\n' + lines.filter(line => !line.startsWith(replayPrefix)).join('\n'));
    console.log('CLI/Bridge comparisons:', report.comparisons.filter(row => row.passed).length, '/', report.comparisons.length);
    assert.equal(report.passed, true, 'CLI/Bridge replay differs from documented expectations: ' +
      JSON.stringify({ failed: report.comparisons.filter(row => !row.passed), unexpectedIds: report.unexpectedIds }));
  }
} finally {
  await rm(join(dir, temporary), { force: true });
}
console.log('Original CLI/Bridge exit:', original.status, '; B-06 adaptation records contract rejection and preserves later probes.');
