import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { verifySdkLock, expectedLockSha256 } from '../reference/agents/sdk-lock.js';

const base = new URL('../reference/agents/', import.meta.url);
const bytes = await readFile(new URL('sdk-package-lock.json', base));
const manifest = JSON.parse(await readFile(new URL('sdk-package.json', base), 'utf8'));

test('SDK reference lock preserves the verified artifact and complete fixed graph', () => {
  assert.deepEqual(verifySdkLock(bytes, manifest), {
    sha256: expectedLockSha256, packageCount: 94, sdkVersion: '1.25.3'
  });
});

test('SDK reference rejects altered lock bytes and mismatched manifests', () => {
  const modified = Buffer.concat([bytes, Buffer.from(' ')]);
  assert.throws(() => verifySdkLock(modified, manifest), /digest mismatch/);
  assert.throws(() => verifySdkLock(bytes.toString(), manifest), TypeError);
  for (const changed of [
    { ...manifest, private: false },
    { ...manifest, dependencies: { '@modelcontextprotocol/sdk': '^1.25.3' } },
    { ...manifest, dependencies: { ...manifest.dependencies, extra: '1.0.0' } },
    { ...manifest, version: '1.0.0' }
  ]) assert.throws(() => verifySdkLock(bytes, changed), /manifest mismatch/);
});
