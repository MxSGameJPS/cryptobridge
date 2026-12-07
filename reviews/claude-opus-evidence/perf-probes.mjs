// Scanner resource probes for reviews/claude-opus.md. Each scenario runs in a fresh child process
// and reports wall time, peak RSS (resourceUsage().maxRSS) and coverage. Synthetic fixtures only.
// Run: node reviews/claude-opus-evidence/perf-probes.mjs
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const scannerUrl = pathToFileURL(join(repo, 'packages', 'scanner', 'index.js')).href;

const line = i => `import { createHash } from 'node:crypto';\nconst A${i} = 'sha256';\nexport const h${i} = () => createHash(A${i});\ncreateHash('md5');\n`;
const scenarios = {
  'P-01 2000 small files': async dir => { for (let i = 0; i < 2000; i++) await writeFile(join(dir, `f${i}.mjs`), line(i)); },
  'P-02 one ~1 MiB file (~30k calls)': async dir => {
    let s = "import { createHash } from 'node:crypto';\n";
    for (let i = 0; s.length < 1000000; i++) s += `const v${i} = 'sha256'; createHash(v${i});\n`;
    await writeFile(join(dir, 'big.mjs'), s);
  },
  'P-03 deeply nested parentheses (~0.9 MiB)': async dir => {
    const depth = 450000;
    await writeFile(join(dir, 'deep.js'), 'const x = ' + '('.repeat(depth) + '1' + ')'.repeat(depth) + ';\n');
  },
  'P-04 200 files x 30 cross-imports (resolver cache = 16)': async dir => {
    for (let i = 0; i < 200; i++) {
      let s = "import { createHash } from 'node:crypto';\n" + `export const K${i} = 'sha256';\n`;
      for (let j = 1; j <= 30; j++) { const t = (i + j * 7) % 200; s += `import { K${t} as k${j} } from './m${t}.mjs';\ncreateHash(k${j});\n`; }
      s += '// pad ' + 'y'.repeat(20000) + '\n';
      await writeFile(join(dir, `m${i}.mjs`), s);
    }
  },
  'P-05 200 files, no cross-imports (baseline for P-04)': async dir => {
    for (let i = 0; i < 200; i++) {
      let s = "import { createHash } from 'node:crypto';\n" + `export const K${i} = 'sha256';\n`;
      for (let j = 1; j <= 30; j++) s += `const k${j} = 'sha256';\ncreateHash(k${j});\n`;
      s += '// pad ' + 'y'.repeat(20000) + '\n';
      await writeFile(join(dir, `m${i}.mjs`), s);
    }
  },
  'P-06 40 x ~1 MiB files (32 MiB snapshot cap)': async dir => {
    const body = '// ' + 'z'.repeat(1024 * 1024 - 10) + '\n';
    for (let i = 0; i < 40; i++) await writeFile(join(dir, `p${String(i).padStart(2, '0')}.js`), body);
  },
  'P-07 one minified-style line, 100k declarators + crypto call': async dir => {
    const parts = []; for (let i = 0; i < 100000; i++) parts.push(`a${i}=b${i}`);
    await writeFile(join(dir, 'min.js'), 'var ' + parts.join(',') + ';require("crypto").createHash("md5");');
  }
};

if (process.argv.includes('--heavy')) {
  for (const key of Object.keys(scenarios)) delete scenarios[key];
  scenarios['P-08 800 files x 60 cross-imports, ~36 KiB each (~28 MiB, under every cap)'] = async dir => {
    for (let i = 0; i < 800; i++) {
      let s = "import { createHash } from 'node:crypto';\n" + `export const K${i} = 'sha256';\n`;
      for (let j = 1; j <= 60; j++) { const t = (i + j * 13) % 800; s += `import { K${t} as k${j} } from './m${t}.mjs';\ncreateHash(k${j});\n`; }
      s += '// pad ' + 'y'.repeat(32000) + '\n';
      await writeFile(join(dir, `m${i}.mjs`), s);
    }
  };
}

const child = `
const { scan } = await import(process.argv[1]);
const t = process.hrtime.bigint();
let r, err;
try { r = await scan(process.argv[2]); } catch (e) { err = e.message; }
const ms = Number(process.hrtime.bigint() - t) / 1e6;
console.log(JSON.stringify({ ms, maxRSSMiB: Math.round(process.resourceUsage().maxRSS / 1024), err,
  findings: r?.findings.length, operations: r?.operations.length, coverage: r?.coverage,
  semanticSkipped: r ? [...new Set(r.semanticSkipped.map(s => s.reason))] : undefined, skipped: r?.skipped.length }));
`;

console.log(`Node ${process.version} ${process.platform}/${process.arch}`);
console.log('| Scenario | Wall ms | Peak RSS MiB | Files read / parsed | Findings / ops | Truncated | Semantic skip | Error |');
console.log('|---|---|---|---|---|---|---|---|');
for (const [name, build] of Object.entries(scenarios)) {
  const dir = await mkdtemp(join(tmpdir(), 'cb-perf-'));
  try {
    await build(dir);
    const res = spawnSync(process.execPath, ['--input-type=module', '-e', child, scannerUrl, dir], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 600000 });
    let j; try { j = JSON.parse(res.stdout.trim().split('\n').pop()); } catch { j = { err: (res.stderr || 'no output').slice(0, 120).replace(/\n/g, ' ') }; }
    console.log(`| ${name} | ${j.ms?.toFixed(0) ?? '-'} | ${j.maxRSSMiB ?? '-'} | ${j.coverage ? j.coverage.filesRead + ' / ' + j.coverage.filesParsed : '-'} | ${j.findings ?? '-'} / ${j.operations ?? '-'} | ${j.coverage?.truncated ?? '-'} | ${j.semanticSkipped?.join(',') || '-'} | ${j.err ?? '-'} |`);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
