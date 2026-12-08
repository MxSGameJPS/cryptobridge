import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

test('documented source-only launch descriptor works without report grants', async t => {
  const guide = await readFile(new URL('../doc/mcp-setup.html', import.meta.url), 'utf8');
  const descriptor = JSON.parse(guide.match(/<pre><code>(\{\s*"command"[\s\S]*?\})<\/code><\/pre>/)[1]);
  assert.equal(descriptor.command, '/absolute/path/to/node');
  assert.deepEqual(descriptor.args, [
    '/absolute/path/to/cryptobridge-local/packages/agents/stdio.js',
    '--workspace', '/absolute/authorized/workspace', '--project', 'app=projects/app'
  ]);
  const root = await mkdtemp(join(tmpdir(), 'cb-setup-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, 'projects', 'app'), { recursive: true });
  await writeFile(join(root, 'projects', 'app', 'private-marker.js'),
    "import { createHash } from 'node:crypto'; createHash('sha256');");
  const args = descriptor.args.map(arg => arg === descriptor.args[0]
    ? fileURLToPath(new URL('../packages/agents/stdio.js', import.meta.url))
    : arg === '/absolute/authorized/workspace' ? root : arg);
  const rpc = (id, method, params) => ({ jsonrpc: '2.0', id, method, params });
  const input = [
    rpc(1, 'initialize', { protocolVersion: '2025-11-25', capabilities: {},
      clientInfo: { name: 'setup-reference', version: '1' } }),
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    rpc(2, 'tools/list', {}),
    rpc(3, 'tools/call', { name: 'get_capabilities', arguments: {} }),
    rpc(4, 'tools/call', { name: 'scan_project', arguments: { projectId: 'app' } }),
    rpc(5, 'tools/call', { name: 'scan_project', arguments: { projectId: 'unregistered' } })
  ].map(item => JSON.stringify(item)).join('\n') + '\n';
  const result = spawnSync(process.execPath, args, { input, encoding: 'utf8', timeout: 30000,
    maxBuffer: 65536 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const messages = result.stdout.trim().split('\n').map(line => JSON.parse(line));
  assert.equal(messages.length, 5);
  assert.deepEqual(messages[1].result.tools.map(tool => tool.name), ['get_capabilities', 'scan_project']);
  const decode = message => JSON.parse(message.result.content[0].text);
  assert.equal(decode(messages[2]).sourceScanning, true);
  assert.equal(decode(messages[2]).reportSummaries, false);
  assert.equal(decode(messages[3]).counts.staticOperations, 1);
  assert.equal(decode(messages[3]).outcome, 'inconclusive');
  assert.equal(decode(messages[3]).executionAuthorized, false);
  assert.equal(decode(messages[4]).status, 'unavailable');
  for (const marker of [root, 'private-marker.js', 'SHA-256']) {
    assert.equal(result.stdout.includes(marker), false);
  }
});

test('setup guide is linked from the documentation index and agent page', async () => {
  for (const page of ['index.html', 'agents.html']) {
    const html = await readFile(new URL('../doc/' + page, import.meta.url), 'utf8');
    assert.ok(html.includes('href="mcp-setup.html"'));
  }
});
