// Round-5 probe: D-01 through MCP compare_reports / check_policy / scan_project. Synthetic data. Run: node mcp-d01.mjs <repo> <d1 outdir>
import { mkdtemp, mkdir, writeFile, readFile, cp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawn } from 'node:child_process';
const repo = resolve(process.argv[2]), src = resolve(process.argv[3]);
const ws = await mkdtemp(join(tmpdir(), 'cb-mcp5-'));
const names = ['base', 'root-nm', 'nested-nm', 'deep-nm', 'dist'];
const args = [join(repo, 'packages/agents/stdio.js'), '--workspace', ws, '--policy', 'p.json'];
await writeFile(join(ws, 'p.json'), await readFile(join(repo, 'policies/example.json')));
for (const n of names) { await cp(join(src, n + '.json'), join(ws, n + '.json')); args.push('--report', `${n}=${n}.json`); }
const legacy = JSON.parse(await readFile(join(src, 'nested-nm.json'))); delete legacy.scopeExclusions; await writeFile(join(ws, 'old.json'), JSON.stringify(legacy)); args.push('--report', 'old=old.json');
const c = spawn(process.execPath, args, { stdio: ['pipe', 'pipe', 'pipe'] });
let buf = '', err = '', id = 0; const p = new Map();
c.stderr.on('data', d => err += d);
c.stdout.on('data', d => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); p.get(m.id)?.(m); } });
const call = (method, params) => new Promise(r => { const k = ++id; p.set(k, r); c.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: k, method, params }) + '\n'); setTimeout(() => r({ timeout: true }), 30000); });
await call('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'probe', version: '0' } });
c.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
const tools = (await call('tools/list', {})).result.tools; const t = tools.find(x => x.name === 'compare_reports'); const keys = Object.keys(t.inputSchema.properties); console.log('compare_reports args', keys.join(','));
for (const [a, b] of [['base', 'base'], ['base', 'root-nm'], ['base', 'nested-nm'], ['nested-nm', 'base'], ['base', 'deep-nm'], ['base', 'dist'], ['base', 'old']]) {
  const r = await call('tools/call', { name: 'compare_reports', arguments: { [keys[0]]: a, [keys[1]]: b } }); const s = JSON.stringify(r.result?.structuredContent ?? r.result ?? r);
  console.log(`${a}->${b}`, JSON.stringify((r.result?.structuredContent ?? {}).coverage ?? JSON.parse(s)), 'leak=' + /node_modules|secret-name|packages\/a/.test(s));
}
for (const n of ['base', 'nested-nm']) { const r = await call('tools/call', { name: 'check_policy', arguments: { reportId: n } }); console.log('check_policy', n, JSON.stringify(r.result?.structuredContent ?? r).slice(0, 500)); }
c.stdin.end(); console.log('stderr', err.trim() || '(empty)');
