import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { verifyModernSdkLock, expectedModernLockSha256 } from '../reference/agents/modern-sdk-lock.js';

const bytes = await readFile(new URL('../reference/agents/modern-sdk-package-lock.json', import.meta.url));
const manifest = JSON.parse(await readFile(new URL('../reference/agents/modern-sdk-package.json', import.meta.url)));

test('modern SDK lock retains the exact validated dependency graph', () => {
  assert.deepEqual(verifyModernSdkLock(bytes, manifest), {
    sha256: expectedModernLockSha256, packageCount: 13
  });
});

test('modern SDK lock rejects byte changes and manifest drift', () => {
  assert.throws(() => verifyModernSdkLock(Buffer.concat([bytes, Buffer.from(' ')]), manifest), /digest mismatch/);
  assert.throws(() => verifyModernSdkLock(bytes.toString(), manifest));
  for (const changed of [
    { ...manifest, private: false },
    { ...manifest, version: '1.0.0' },
    { ...manifest, dependencies: { '@modelcontextprotocol/client': '^2.4.0' } },
    { ...manifest, dependencies: { ...manifest.dependencies, extra: '1.0.0' } }
  ]) assert.throws(() => verifyModernSdkLock(bytes, changed));
});
