import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readdir, readFile, writeFile, mkdir } from 'node:fs/promises';
import { resolve, relative, extname } from 'node:path';
import { landingPages, verifyLandingPolicy } from '../lib/static-csp.mjs';
import { verifyErrorExport } from '../lib/error-page.mjs';

const root = resolve('out');
const errorPages = await verifyErrorExport(root);
const files = [];
async function walk(directory) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = resolve(directory, entry.name);
    if (entry.isDirectory()) await walk(path);
    else {
      assert.ok(entry.isFile(), 'Unexpected non-file export: ' + path);
      const bytes = await readFile(path);
      files.push({ path: relative(root, path).replaceAll('\\', '/'), bytes: bytes.length });
    }
  }
}
await walk(root);
const totalBytes = files.reduce((sum, file) => sum + file.bytes, 0);
const exportBudget = 2 * 1024 * 1024;
assert.ok(totalBytes <= exportBudget, 'Static export exceeds 2 MiB uncompressed budget');
const byExtension = {};
for (const file of files) {
  const ext = extname(file.path) || '(none)';
  byExtension[ext] = (byExtension[ext] || 0) + file.bytes;
}
const worker = await readFile(resolve(root, 'playground/worker.mjs'));
const record = JSON.parse(await readFile(resolve(root, 'playground/build-record.json'), 'utf8'));
assert.equal(worker.length, record.workerBytes);
assert.equal(createHash('sha256').update(worker).digest('hex'), record.workerSha256);
assert.ok(worker.length <= 24 * 1024, 'Worker exceeds 24 KiB');
assert.ok(!files.some(file => file.path.includes('__diagnostic-worker') || file.path.split('/').includes('__test__')), 'CI-only diagnostics must not be exported');
const landingCsp = [];
for (const page of landingPages) {
  const result = verifyLandingPolicy(await readFile(resolve(root, page), 'utf8'));
  landingCsp.push({ page, inlineHashes: result.inlineHashes });
}
const report = { errorPages, landingCsp, fileCount: files.length, totalBytes, exportBudget, byExtension, workerBytes: worker.length, workerSha256: record.workerSha256, largest: files.sort((a,b) => b.bytes - a.bytes || a.path.localeCompare(b.path)).slice(0, 10) };
await mkdir('browser-evidence', { recursive: true });
await writeFile('browser-evidence/static-size.json', JSON.stringify(report, null, 2) + '\n');
console.log('Static export inventory:', JSON.stringify(report));
