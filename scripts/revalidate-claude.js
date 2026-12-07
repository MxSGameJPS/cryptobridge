import { readFile, writeFile, mkdir, rm } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import assert from 'node:assert/strict';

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

const original = run('cli-bridge-probes.mjs');
await writeFile(join(out, 'cli-bridge-original.json'), JSON.stringify(original, null, 2));
const source = await readFile(join(dir, 'cli-bridge-probes.mjs'), 'utf8');
const marker = "  const b = createBridge({ allowedSuites: ['ed25519'], provider: evil });";
const end = source.indexOf('\n}', source.indexOf(marker));
assert.ok(source.includes(marker) && end >= 0);
const start = source.indexOf(marker);
const adapted = source.slice(0, start) + '  try {\n' + source.slice(start, end) +
  "\n  } catch (error) { log('B-06', 'incomplete custom provider', 'rejected: ' + error.message, 'rejected at construction'); }" + source.slice(end);
const gateMarker = "[cli, 'check', dir, '--policy', examplePolicy]";
assert.ok(adapted.includes(gateMarker));
const temporary = '.revalidation-' + process.pid + '.mjs';
try {
  for (const [mode, script] of [
    ['investigative', adapted.replace(gateMarker, "[cli, 'check', dir, '--policy', examplePolicy, '--investigative']")],
    ['strict', adapted.replace(gateMarker, "[cli, 'check', dir, '--policy', examplePolicy, '--strict']")]
  ]) {
    await writeFile(join(dir, temporary), script, { flag: 'wx' });
    const result = run(temporary);
    await rm(join(dir, temporary));
    await writeFile(join(out, 'cli-bridge-' + mode + '.json'), JSON.stringify(result, null, 2));
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.split('\n').filter(line => /^\| [GB]-\d\d /.test(line)).length, 23);
    console.log(mode + ':\n' + result.stdout);
  }
} finally {
  await rm(join(dir, temporary), { force: true });
}
console.log('Original CLI/Bridge exit:', original.status, '; B-06 adaptation records contract rejection and preserves later probes.');
