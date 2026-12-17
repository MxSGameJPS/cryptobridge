// Local link/anchor check over doc/*.html and README. node links.mjs <repo>
import { readdirSync, readFileSync, existsSync } from 'node:fs'; import { join, dirname, resolve } from 'node:path';
const r = resolve(process.argv[2]); let n = 0, bad = 0;
const files = [...readdirSync(join(r, 'doc')).filter(f => f.endsWith('.html')).map(f => join(r, 'doc', f)), join(r, 'README.md')];
for (const f of files) { const t = readFileSync(f, 'utf8'); for (const m of t.matchAll(/href="([^"]+)"|\]\(([^)\s]+)\)/g)) { const u = m[1] ?? m[2]; if (/^(https?:|mailto:)/.test(u)) continue; n++; const [p, a] = u.split('#'); const target = p ? resolve(dirname(f), p) : f; if (!existsSync(target)) { bad++; console.log('missing', f.slice(r.length), u); } else if (a && target.endsWith('.html') && !readFileSync(target, 'utf8').includes(`id="${a}"`)) { bad++; console.log('anchor', f.slice(r.length), u); } } }
console.log({ links: n, bad });
