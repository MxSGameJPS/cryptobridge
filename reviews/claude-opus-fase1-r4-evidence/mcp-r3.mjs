// Round-3 MCP probes for N-11 limits (outside the repository). Synthetic data only.
// Run: node mcp-r3.mjs <repoDir>
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawn } from 'node:child_process';

const repo = resolve(process.argv[2]);
const stdio = join(repo, 'packages', 'agents', 'stdio.js');
const base = await mkdtemp(join(tmpdir(), 'cb-mcp3-'));
const ws = join(base, 'ws');
await mkdir(join(ws, 'app'), { recursive: true });
await writeFile(join(ws, 'app', 'package.json'), '{"name":"app","version":"0.0.0"}');
await writeFile(join(ws, 'app', 'a.mjs'), "import { createHash } from 'node:crypto';\ncreateHash('md5');\n");

function session() {
  const child = spawn(process.execPath, [stdio, '--workspace', ws, '--project', 'app=app'], { stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = ''; let err = ''; const lines = []; const waiters = [];
  child.stdout.on('data', d => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { lines.push(buf.slice(0, i)); buf = buf.slice(i + 1); waiters.splice(0).forEach(w => w()); } });
  child.stderr.on('data', d => { err += d; });
  child.stdin.on('error', () => {});
  const exited = new Promise(r => child.on('exit', code => r(code)));
  return {
    send(o) { child.stdin.write((typeof o === 'string' ? o : JSON.stringify(o)) + '\n'); },
    raw(b) { child.stdin.write(b); },
    async next(ms = 8000) { if (lines.length) return lines.shift(); await Promise.race([new Promise(r => waiters.push(r)), new Promise(r => setTimeout(r, ms))]); return lines.shift() ?? '(no response)'; },
    end() { child.stdin.end(); }, kill() { child.kill(); }, exited, get stderr() { return err; }, child
  };
}
const init = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'probe', version: '0' } } };
const out = [];
const rec = (id, t, o) => out.push(`| ${id} | ${t} | ${String(o).replace(/\|/g, '\\|').slice(0, 300)} |`);
const big = n => JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'ping', params: { pad: 'x'.repeat(n) } });

{ // two oversized frames in one session
  const s = session(); s.send(init); await s.next(); s.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  s.send(big(20000)); rec('M3-01', '1st 20 KB frame', await s.next());
  s.send({ jsonrpc: '2.0', id: 2, method: 'ping' }); rec('M3-02', 'ping after 1st', await s.next());
  s.send(big(20000)); rec('M3-03', '2nd 20 KB frame', await s.next(3000));
  s.end(); rec('M3-04', 'exit code / stderr', `${await s.exited} / ${s.stderr.trim()}`);
}
{ // frame above discard limit (64 KiB)
  const s = session(); s.send(init); await s.next();
  s.send(big(100000)); rec('M3-05', '100 KB frame', await s.next(3000));
  s.end(); rec('M3-06', 'exit code / stderr', `${await s.exited} / ${s.stderr.trim()}`);
}
{ // 8 MiB without newline: memory bound
  const s = session(); s.send(init); await s.next();
  const chunk = Buffer.alloc(1 << 20, 0x61); let wrote = 0;
  for (let i = 0; i < 8; i++) { if (s.child.exitCode !== null) break; s.raw(chunk); wrote++; }
  const code = await Promise.race([s.exited, new Promise(r => setTimeout(() => r('still running'), 4000))]);
  rec('M3-07', '8 MiB without newline', `chunks written=${wrote}; exit=${code}; stderr=${s.stderr.trim()}`);
  s.kill();
}
{ // 17 concurrent scan requests (queue limit 16)
  const s = session(); s.send(init); await s.next(); s.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  for (let i = 0; i < 17; i++) s.send({ jsonrpc: '2.0', id: 100 + i, method: 'tools/call', params: { name: 'scan_project', arguments: { projectId: 'app' } } });
  const got = []; for (let i = 0; i < 17; i++) { const l = await s.next(30000); if (l === '(no response)') break; got.push(l); }
  const errs = got.filter(l => l.includes('"error"')).map(l => JSON.parse(l).error.code);
  s.end(); const code = await s.exited;
  rec('M3-08', '17 queued scans', `responses=${got.length}; errorCodes=${JSON.stringify(errs)}; exit=${code}`);
}
console.log('| ID | Case | Observed |\n|---|---|---|\n' + out.join('\n'));
