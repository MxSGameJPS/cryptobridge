// Round-2 local MCP stdio probes (outside the repository). Synthetic data only; no real client.
// Run: node mcp-probe.mjs <repoDir>
import { mkdtemp, mkdir, writeFile, rename, symlink, link } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawn } from 'node:child_process';

const repo = resolve(process.argv[2]);
const stdio = join(repo, 'packages', 'agents', 'stdio.js');
const base = await mkdtemp(join(tmpdir(), 'cb-mcp-'));
const ws = join(base, 'ws');
const outside = join(base, 'outside');
await mkdir(join(ws, 'projects', 'app'), { recursive: true });
await mkdir(join(ws, 'projects', 'app2'), { recursive: true });
await mkdir(outside, { recursive: true });
await writeFile(join(ws, 'projects', 'app', 'package.json'), '{"name":"app","version":"0.0.0"}');
await writeFile(join(ws, 'projects', 'app', 'a.mjs'), "import { createHash } from 'node:crypto';\ncreateHash('md5');\n");
await writeFile(join(ws, 'projects', 'app2', 'a.mjs'), "import { createHash } from 'node:crypto';\ncreateHash('sha256');\n");
await writeFile(join(outside, 'secret.mjs'), "import { createHash } from 'node:crypto';\ncreateHash('sha1'); const API_KEY='sk-SYNTHETIC-123';\n");
const notes = [];
try { await symlink(outside, join(ws, 'projects', 'app', 'jlink'), 'junction'); notes.push('junction created'); } catch (e) { notes.push('junction failed: ' + e.code); }
try { await link(join(outside, 'secret.mjs'), join(ws, 'projects', 'app', 'hard.mjs')); notes.push('hard link created'); } catch (e) { notes.push('hard link failed: ' + e.code); }

function session(args) {
  const child = spawn(process.execPath, [stdio, ...args], { stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '', err = '';
  const waiters = [];
  const lines = [];
  child.stdout.on('data', d => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { lines.push(buf.slice(0, i)); buf = buf.slice(i + 1); waiters.splice(0).forEach(w => w()); } });
  child.stderr.on('data', d => { err += d; });
  child.stdin.on('error', () => {});
  const exited = new Promise(r => child.on('exit', (code) => r(code)));
  return {
    send(obj) { child.stdin.write((typeof obj === 'string' ? obj : JSON.stringify(obj)) + '\n'); },
    raw(bytes) { child.stdin.write(bytes); },
    async next(ms = 20000) {
      if (lines.length) return lines.shift();
      await Promise.race([new Promise(r => waiters.push(r)), new Promise(r => setTimeout(r, ms))]);
      return lines.shift();
    },
    end() { child.stdin.end(); },
    kill() { child.kill(); },
    exited, get stderr() { return err; }
  };
}
const init = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'probe', version: '0' } } };
const results = [];
const rec = (id, title, observed) => results.push({ id, title, observed: String(observed).replace(/\|/g, '\\|').slice(0, 600) });

// Session A: one project grant.
{
  const s = session(['--workspace', ws, '--project', 'app=projects/app']);
  s.send(init); rec('M-01', 'initialize', await s.next());
  s.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  s.send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  const tl = await s.next(); rec('M-02', 'tools/list names', (() => { try { return JSON.parse(tl).result.tools.map(t => t.name).join(','); } catch { return tl; } })());
  s.send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'scan_project', arguments: { projectId: 'app' } } });
  rec('M-03', 'scan_project app (has junction + hard link to outside)', await s.next(60000));
  s.send({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'scan_project', arguments: { projectId: '../outside' } } });
  rec('M-04', 'scan_project traversal id', await s.next());
  s.send({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'scan_project', arguments: { projectId: 'app2' } } });
  rec('M-05', 'scan_project valid-but-unregistered id', await s.next());
  s.send({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'export_cbom', arguments: { reportId: 'x' } } });
  rec('M-06', 'export_cbom without grant', await s.next());
  s.send({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'scan_project', arguments: { projectId: 'app', extra: 1 } } });
  rec('M-07', 'additional argument', await s.next());
  s.send('[{"jsonrpc":"2.0","id":8,"method":"tools/list"}]');
  rec('M-08', 'JSON-RPC batch array', await s.next());
  s.send('{"jsonrpc":"2.0","id":9,"method":"tools/list"');
  rec('M-09', 'malformed JSON', await s.next());
  s.raw(Buffer.from([0x7b, 0xff, 0xfe, 0x7d, 0x0a]));
  rec('M-10', 'invalid UTF-8 frame', await s.next());
  s.send({ jsonrpc: '2.0', id: 10, method: 'resources/list' });
  rec('M-11', 'unknown method resources/list', await s.next());
  s.send({ jsonrpc: '2.0', id: 11, method: 'tools/call', params: { name: 'scan_project', arguments: { projectId: 'app' } } });
  s.send({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 11, reason: 'probe' } });
  rec('M-12', 'cancel in-flight scan', (await s.next(8000)) ?? '(no response: cancelled request suppressed)');
  s.send({ jsonrpc: '2.0', id: 12, method: 'ping' });
  rec('M-13', 'ping after cancel', (await s.next(8000)) ?? '(no response)');
  s.send('{"jsonrpc":"2.0","id":13,"method":"tools/list","pad":"' + 'x'.repeat(20000) + '"}');
  rec('M-14', 'oversized 20 KB frame', (await s.next(5000)) ?? '(no response)');
  s.send({ jsonrpc: '2.0', id: 14, method: 'ping' });
  rec('M-15', 'ping after oversized frame', (await s.next(5000)) ?? '(no response)');
  s.end();
  rec('M-16', 'exit code after stdin end', await Promise.race([s.exited, new Promise(r => setTimeout(() => r('timeout'), 10000))]));
  rec('M-17', 'stderr', s.stderr.trim() || '(empty)');
  s.kill();
}
// Session B: swap the registered directory with a junction after registration.
{
  const s = session(['--workspace', ws, '--project', 'app2=projects/app2']);
  s.send(init); await s.next();
  s.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  try {
    await rename(join(ws, 'projects', 'app2'), join(ws, 'projects', 'app2-moved'));
    await symlink(outside, join(ws, 'projects', 'app2'), 'junction');
    notes.push('swap done');
  } catch (e) { notes.push('swap failed: ' + e.code); }
  s.send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'scan_project', arguments: { projectId: 'app2' } } });
  rec('M-18', 'scan after directory swapped for junction to outside', await s.next(60000));
  s.kill();
}
// Session C: registrations pointing at a junction, outside, a drive root and overlapping paths.
for (const [id, args] of [
  ['M-19', ['--workspace', ws, '--project', 'x=projects/app/jlink']],
  ['M-20', ['--workspace', ws, '--project', 'x=../outside']],
  ['M-21', ['--workspace', 'C:\\', '--project', 'x=Windows']],
  ['M-22', ['--workspace', ws, '--project', 'x=projects/app', '--project', 'y=projects/app/sub']]
]) {
  const s = session(args);
  s.send(init);
  const r = await s.next(5000);
  rec(id, 'registration ' + args.slice(2).join(' '), (r ?? '(no response)') + ' | exit=' + await Promise.race([s.exited, new Promise(r2 => setTimeout(() => r2('running'), 3000))]) + ' | ' + s.stderr.trim());
  s.kill();
}
console.log('Notes:', notes.join('; '));
console.log('| ID | Probe | Observed |');
console.log('|---|---|---|');
for (const r of results) console.log(`| ${r.id} | ${r.title} | ${r.observed} |`);
process.exit(0);
