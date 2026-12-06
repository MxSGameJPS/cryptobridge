import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { scan } from '../packages/scanner/index.js';
import { inventory } from '../packages/inventory/index.js';
import { evaluate } from '../packages/policy/index.js';

async function fixture(run) {
  const root = await mkdtemp(join(tmpdir(), 'cryptobridge-'));
  try {
    await run(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test('scanner reports locations and excludes generated directories', async () => {
  await fixture(async root => {
    await mkdir(join(root, 'node_modules'));
    await writeFile(join(root, 'node_modules', 'ignored.js'), 'const algorithm = "MD5";');
    await writeFile(join(root, 'auth.js'), 'const algorithm = "ES256";');
    const result = await scan(root);
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].column, 20);
    assert.equal(result.findings[0].algorithm, 'P-256');
    assert.equal(result.coverage.filesRead, 1);
    assert.equal(result.coverage.excludedDirectories, 1);
  });
});

test('scanner records files beyond its size limit', async () => {
  await fixture(async root => {
    await writeFile(join(root, 'large.js'), Buffer.alloc(1024 * 1024 + 1));
    const result = await scan(root);
    assert.deepEqual(result.skipped, ['large.js']);
    assert.equal(result.coverage.filesRead, 0);
  });
});

test('inventory reads nested npm lock entries without returning URLs', async () => {
  await fixture(async root => {
    await writeFile(join(root, 'package.json'), JSON.stringify({
      dependencies: { jose: 'https://example.invalid/private' }
    }));
    await writeFile(join(root, 'package-lock.json'), JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/example/node_modules/jose': { version: '6.0.0', resolved: 'https://example.invalid/private' }
      }
    }));
    const result = await inventory(root);
    assert.equal(result.resolved.length, 1);
    assert.equal(result.resolved[0].version, '6.0.0');
    assert.equal(result.dependencies[0].range, '[non-semver specification omitted]');
    assert.ok(!JSON.stringify(result).includes('https://'));
  });
});

test('prototype properties do not become policy classifications', () => {
  assert.equal(evaluate([{ algorithm: 'constructor' }])[0].status, 'unknown');
});
