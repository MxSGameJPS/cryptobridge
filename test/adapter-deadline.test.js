import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

for (const bun of [false, true]) {
  test(`adapter evidence deadlines during startup do not abort the caller (bun.lock: ${bun})`, { timeout: 120000 }, async () => {
    const root = await mkdtemp(join(tmpdir(), 'cryptobridge-adapter-deadline-'));
    try {
      await writeFile(join(root, 'package.json'), '{"dependencies":{"bcryptjs":"2.4.3"}}');
      if (bun) {
        await writeFile(join(root, 'bun.lock'), JSON.stringify({
          lockfileVersion: 1, workspaces: { '': { dependencies: { bcryptjs: '2.4.3' } } },
          packages: { bcryptjs: ['bcryptjs@2.4.3', '', {}, 'sha512-x'] }
        }));
      }
      const moduleUrl = new URL('../packages/inventory/index.js', import.meta.url).href;
      const script = `
        import assert from 'node:assert/strict';
        import { adapterEvidence } from ${JSON.stringify(moduleUrl)};
        const expected = ${bun ? "['2.4.3']" : 'undefined'};
        const check = result => assert.deepEqual(result.lockfiles[0]?.packages.bcryptjs.versions, expected);
        for (const maxDurationMs of [1, 10, 20, 30, 40, 50, 60, 80, 100, 140, 180, 220, 300]) {
          const result = await adapterEvidence(process.argv[1], ['bcryptjs'], { maxDurationMs });
          if (result) check(result);
        }
        check(await adapterEvidence(process.argv[1], ['bcryptjs']));
        console.log('completed');
      `;
      const { stdout } = await promisify(execFile)(process.execPath,
        ['--input-type=module', '-e', script, root], { timeout: 110000 });
      assert.equal(stdout.trim(), 'completed');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
}
