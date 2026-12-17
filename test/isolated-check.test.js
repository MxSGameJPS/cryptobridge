import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

test('isolated check preserves result codes and rejects incomplete subprocess output', async () => {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-isolated-'));
  try {
    const policy = join(root, 'policy.json');
    await writeFile(policy, '{"version":"fixture","statuses":{"MD5":"blocked"}}');
    await writeFile(join(root, 'a.js'), "require('crypto').createHash('md5');");
    const script = fileURLToPath(new URL('../scripts/isolated-check.js', import.meta.url));
    const run = (ms, bytes, heap = 256) => spawnSync(process.execPath,
      [script, String(ms), String(bytes), String(heap), root, '--policy', policy],
      { encoding: 'utf8', timeout: 30000 });
    const blocked = run(10000, 1048576);
    assert.equal(blocked.status, 1, blocked.stderr);
    assert.equal(JSON.parse(blocked.stdout).check.outcome, 'blocked');
    const limit = run(10000, 256);
    assert.equal(limit.status, 3);
    assert.equal(limit.stdout, '');
    assert.match(limit.stderr, /output-limit/);
    const timeout = run(1, 1048576);
    assert.equal(timeout.status, 3);
    assert.equal(timeout.stdout, '');
    assert.match(timeout.stderr, /time-limit/);
    assert.equal(run(10000, 1048576, 1).status, 3);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
