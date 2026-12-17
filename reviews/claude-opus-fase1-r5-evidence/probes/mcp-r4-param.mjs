// Round-4 probe: MCP policy-check parity with parameterRules (synthetic data, outside repo). Run: node mcp-r4-param.mjs <repoDir>
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawn } from 'node:child_process';
const repo = resolve(process.argv[2]);
const base = await mkdtemp(join(tmpdir(), 'cb-mcp4-'));
const ws = join(base, 'ws');
const cases = { weak: 'modulusLength: 1024', strong: 'modulusLength: 4096', dyn: 'modulusLength: Number(process.env.B)' };
for (const [n, p] of Object.entries(cases)) {
  await mkdir(join(ws, n), { recursive: true });
  await writeFile(join(ws, n, 'package.json'), '{"name":"x","version":"0.0.0"}');
  await writeFile(join(ws, n, 'a.mjs'), `import { generateKeyPairSync } from 'node:crypto';\ngenerateKeyPairSync('rsa', { ${p} });\n`);
}
const args = [join(repo, 'packages', 'agents', 'stdio.js'), '--workspace', ws, '--policy', 'p.json']; await writeFile(join(ws,'p.json'), await (await import('node:fs/promises')).readFile(join(repo,'policies','parameter-example.json')));
const { execFileSync } = await import('node:child_process');
for (const n of Object.keys(cases)) { const out = execFileSync(process.execPath, [join(repo,'packages','cli','index.js'),'scan',join(ws,n)]); await writeFile(join(ws, n + '.json'), out); args.push('--report', `${n}=${n}.json`); }
const child = spawn(process.execPath, args, { stdio: ['pipe', 'pipe', 'pipe'] });
let buf = ''; const pending = new Map(); let err = '';
child.stderr.on('data', d => { err += d; });
child.stdout.on('data', d => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); pending.get(m.id)?.(m); } });
let id = 0;
const call = (method, params) => new Promise(r => { const k = ++id; pending.set(k, r); child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: k, method, params }) + '\n'); setTimeout(() => r({ timeout: true }), 30000); });
await call('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'probe', version: '0' } });
child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
const listed = await call('tools/list', {}); const tools = listed.result?.tools ?? []; if (!tools.length) console.log('tools/list raw:', JSON.stringify(listed).slice(0,300));
console.log('tools:', tools.map(t => t.name).join(', '));
const pc = tools.find(t => t.name === 'check_policy') ?? { name: 'check_policy' };
console.log('policy tool schema:', JSON.stringify(pc?.inputSchema ?? null).slice(0, 300));
for (const n of Object.keys(cases)) {
  const res = await call('tools/call', { name: pc.name, arguments: { reportId: n } });
  console.log('MCP', n, JSON.stringify(res.result?.structuredContent ?? res.result ?? res.error ?? res).slice(0, 420));
}
child.stdin.end();
console.log('stderr:', err.trim() || '(empty)');
