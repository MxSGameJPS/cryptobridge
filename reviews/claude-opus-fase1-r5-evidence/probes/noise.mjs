// Coverage-noise measurement on real third-party packages already installed locally (npm CLI's own tree). Read-only. node noise.mjs <repo> <node_modules>
import { readdirSync, readFileSync, existsSync } from 'node:fs'; import { join, resolve } from 'node:path'; import { pathToFileURL } from 'node:url';
const { scan } = await import(pathToFileURL(resolve(process.argv[2], 'index.js')).href);
const root = process.argv[3]; const dirs = [];
for (const n of readdirSync(root)) { if (n.startsWith('.')) continue; if (n.startsWith('@')) for (const m of readdirSync(join(root, n))) dirs.push(n + '/' + m); else dirs.push(n); }
const t = { packages: 0, files: 0, acqFiles: 0, escFiles: 0, acqPkgs: 0, acqPkgsNoCryptoText: 0, incompletePkgs: 0, pkgsWithOps: 0 }; const list = [];
for (const d of dirs) { const p = join(root, d); if (!existsSync(join(p, 'package.json'))) continue; const r = await scan(p); t.packages++; t.files += r.coverage.filesRead;
  const a = r.semanticSkipped.filter(x => x.reason === 'crypto-acquisition-unresolved'), e = r.semanticSkipped.filter(x => x.reason === 'crypto-binding-escape');
  t.acqFiles += a.length; t.escFiles += e.length; if (r.semanticSkipped.length) t.incompletePkgs++; if (r.operations.length) t.pkgsWithOps++;
  if (a.length) { t.acqPkgs++; const c = a.some(x => /crypto|subtle/i.test(readFileSync(join(p, x.file ?? x.path), 'utf8'))); if (!c) t.acqPkgsNoCryptoText++; list.push(d + (c ? ' [menciona crypto]' : '') + ': ' + a.map(x => x.file ?? x.path).slice(0, 3).join(', ')); } }
console.log(JSON.stringify(t)); console.log(list.join('\n'));
