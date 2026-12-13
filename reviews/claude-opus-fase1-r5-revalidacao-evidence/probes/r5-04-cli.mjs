// R5-04: diff na CLI com metadados de exclusão ausentes ou malformados. Uso: node run.mjs <repo> <relatorio base>
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join, resolve } from 'node:path'; import { tmpdir } from 'node:os';
const cli = join(resolve(process.argv[2]), 'packages/cli/index.js'), base = JSON.parse(readFileSync(process.argv[3], 'utf8')), d = mkdtempSync(join(tmpdir(), 'r5-04-'));
const v = { atual: base, ausente: (({ scopeExclusions, ...r }) => r)(base), nulo: { ...base, scopeExclusions: null }, objeto: { ...base, scopeExclusions: {} }, texto: { ...base, scopeExclusions: 'none' }, vazio: { ...base, scopeExclusions: [] }, item_invalido: { ...base, scopeExclusions: [null] }, item_sem_motivo: { ...base, scopeExclusions: [{}] } };
for (const [k, r] of Object.entries(v)) writeFileSync(join(d, k + '.json'), JSON.stringify(r));
for (const [a, b] of [['atual', 'atual'], ['vazio', 'vazio'], ...Object.keys(v).slice(1).filter(k => k !== 'vazio').flatMap(k => [['atual', k], [k, 'atual'], [k, k]])]) {
  const r = spawnSync(process.execPath, [cli, 'diff', join(d, a + '.json'), join(d, b + '.json')], { encoding: 'utf8' });
  let w; try { w = JSON.stringify(JSON.parse(r.stdout).warnings); } catch { w = r.stderr.trim().split('\n')[0].slice(0, 120); }
  console.log(`${a} -> ${b}: exit ${r.status} ${w}`);
}
